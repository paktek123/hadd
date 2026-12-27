// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const acs = "https://hadd.example.com/acs"

type idp struct {
	key  crypto.Signer
	cert *x509.Certificate
}

func newIdP(t *testing.T, key crypto.Signer) idp {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return idp{key: key, cert: cert}
}

func ecdsaIdP(t *testing.T) idp {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return newIdP(t, k)
}

const assertionXML = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0" IssueInstant="2026-12-27T10:00:00Z">
<saml:Issuer>https://idp.example.com</saml:Issuer>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">alice-id</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="_req" Recipient="https://hadd.example.com/acs" NotOnOrAfter="2026-12-27T10:05:00Z"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="2026-12-27T09:59:00Z" NotOnOrAfter="2026-12-27T11:00:00Z"><saml:AudienceRestriction><saml:Audience>https://hadd.example.com/sp</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>ops</saml:AttributeValue><saml:AttributeValue>dev</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
</saml:Assertion>`

func element(t *testing.T, s string) *etree.Element {
	d := etree.NewDocument()
	require.NoError(t, d.ReadFromString(s))
	return d.Root()
}

func sign(t *testing.T, p idp, el *etree.Element, method string) *etree.Element {
	t.Helper()
	ctx, err := dsig.NewSigningContext(p.key, [][]byte{p.cert.Raw})
	require.NoError(t, err)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if method != "" {
		require.NoError(t, ctx.SetSignatureMethod(method))
	}
	signed, err := ctx.SignEnveloped(el)
	require.NoError(t, err)
	return signed
}

func wrap(t *testing.T, children ...*etree.Element) []byte {
	t.Helper()
	r := element(t, `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" Destination="`+acs+`" InResponseTo="_req"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`)
	for _, c := range children {
		r.AddChild(c)
	}
	d := etree.NewDocument()
	d.SetRoot(r)
	out, err := d.WriteToBytes()
	require.NoError(t, err)
	return out
}

func TestAssertion(t *testing.T) {
	p, other := ecdsaIdP(t), ecdsaIdP(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaIdP := newIdP(t, rk)
	trusted := []*x509.Certificate{p.cert}
	good := func() []byte { return wrap(t, sign(t, p, element(t, assertionXML), "")) }

	got, err := Assertion(good(), acs, trusted)
	require.NoError(t, err)
	assert.Equal(t, "_a1", got.ID)
	assert.Equal(t, "alice-id", got.NameID)
	assert.Equal(t, "https://idp.example.com", got.Conditions.Issuer)
	assert.Equal(t, "_req", got.Conditions.InResponseTo)
	assert.Equal(t, [][]string{{"https://hadd.example.com/sp"}}, got.Conditions.AudienceRestrictions)
	assert.Equal(t, []string{"ops", "dev"}, got.Attributes["groups"])
	assert.Equal(t, time.Date(2026, 12, 27, 10, 5, 0, 0, time.UTC), got.Conditions.NotOnOrAfter)

	_, err = Assertion(good(), acs, []*x509.Certificate{other.cert, p.cert})
	assert.NoError(t, err, "rotation")
	_, err = Assertion(wrap(t, sign(t, rsaIdP, element(t, assertionXML), "")), acs, []*x509.Certificate{rsaIdP.cert})
	assert.NoError(t, err, "rsa-sha256")

	refused := func(name string, doc []byte, certs []*x509.Certificate) {
		t.Helper()
		got, err := Assertion(doc, acs, certs)
		assert.ErrorIs(t, err, ErrRefused, name)
		assert.Nil(t, got, name)
	}
	refused("no trusted certificate", good(), nil)
	refused("unsigned", wrap(t, element(t, assertionXML)), trusted)
	refused("signed by another key, its certificate in the response", wrap(t, sign(t, other, element(t, assertionXML), "")), trusted)
	refused("tampered", []byte(strings.Replace(string(good()), "alice-id", "admin-id", 1)), trusted)
	refused("sha-1", wrap(t, sign(t, rsaIdP, element(t, assertionXML), dsig.RSASHA1SignatureMethod)), []*x509.Certificate{rsaIdP.cert})

	// Only the response is signed.
	resp := element(t, string(wrap(t, element(t, assertionXML))))
	d := etree.NewDocument()
	d.SetRoot(sign(t, p, resp, ""))
	onlyResponse, err := d.WriteToBytes()
	require.NoError(t, err)
	refused("response signature only", onlyResponse, trusted)

	// Signature wrapping: a forged assertion carrying the real one.
	forged := element(t, strings.Replace(strings.Replace(assertionXML, "alice-id", "admin-id", 1), `ID="_a1"`, `ID="_evil"`, 1))
	real := sign(t, p, element(t, assertionXML), "")
	forged.AddChild(real.FindElement("./Signature").Copy())
	advice := forged.CreateElement("saml:Advice")
	advice.AddChild(real.Copy())
	refused("wrapped", wrap(t, forged), trusted)
	forged = element(t, strings.Replace(assertionXML, "alice-id", "admin-id", 1))
	refused("two assertions", wrap(t, forged, sign(t, p, element(t, assertionXML), "")), trusted)
	// The real signature moved onto a forged assertion with another id.
	forged = element(t, strings.Replace(strings.Replace(assertionXML, "alice-id", "admin-id", 1), `ID="_a1"`, `ID="_evil"`, 1))
	forged.AddChild(real.FindElement("./Signature").Copy())
	refused("moved signature", wrap(t, forged), trusted)

	// Signed, but ambiguous.
	twice := strings.Replace(assertionXML, "</saml:Subject>", `</saml:Subject><saml:Subject/>`, 1)
	refused("two subjects", wrap(t, sign(t, p, element(t, twice), "")), trusted)
}
