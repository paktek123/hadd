// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package metadata

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testCert(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(der)
}

func doc(cert, use, location string) string {
	return `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.com">
<md:IDPSSODescriptor><md:KeyDescriptor use="` + use + `"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
  ` + cert[:20] + "\n" + cert[20:] + `
</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/post"/>
<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + location + `"/>
</md:IDPSSODescriptor></md:EntityDescriptor>`
}

func TestParse(t *testing.T) {
	cert := testCert(t)
	const loc = "https://idp.example.com/sso"
	got, err := Parse([]byte(doc(cert, "signing", loc)))
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example.com", got.EntityId)
	assert.Equal(t, loc, got.SSOURL)
	assert.Len(t, got.Certificates, 1)

	good := doc(cert, "signing", loc)
	for name, d := range map[string]string{
		"empty":           "",
		"dtd":             `<!DOCTYPE x [<!ENTITY a "b">]>` + strings.TrimPrefix(good, `<?xml version="1.0"?>`),
		"two roots":       good + "<x/>",
		"truncated":       good[:len(good)-5],
		"encryption only": doc(cert, "encryption", loc),
		"http sso":        doc(cert, "signing", "http://idp.example.com/sso"),
		"no sso":          strings.Replace(good, "HTTP-Redirect", "SOAP", 1),
		"bad cert":        doc(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 40))), "signing", loc),
		"no entity id":    strings.Replace(good, `entityID="https://idp.example.com"`, "", 1),
		"wrong namespace": strings.Replace(good, "SAML:2.0:metadata\"", "SAML:1.0:metadata\"", 1),
		"oversized":       good + strings.Repeat(" ", maxDocumentLength),
	} {
		_, err := Parse([]byte(d))
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}
