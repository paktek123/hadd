// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samllogin

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/paktek123/hadd/internal/auth/saml/metadata"
	"github.com/paktek123/hadd/internal/auth/saml/samlflow"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestService(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, db.TestWrapper(t)))
	methods, err := samlstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	state, err := samlflow.NewStore(ctx, rw)
	require.NoError(t, err)
	s, err := New(ctx, methods, state)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	const issuer = "https://idp.example.com"
	id, err := methods.CreateAuthMethod(ctx, org.PublicId, "corp", "", "https://hadd.example.com",
		metadata.IdP{EntityId: issuer, SSOURL: issuer + "/sso", Certificates: []*x509.Certificate{cert}})
	require.NoError(t, err)
	setState := func(state string) {
		_, err := rw.Exec(ctx, `update auth_saml_method set state = ? where public_id = ?`, []any{state, id})
		require.NoError(t, err)
	}
	// A new method is inactive.
	_, err = s.Start(ctx, id, strings.Repeat("s", 32), "")
	assert.ErrorIs(t, err, ErrRefused)
	setState("active-private")
	m, err := methods.LookupAuthMethod(ctx, id)
	require.NoError(t, err)
	sp := ServiceProvider(m)
	secret := strings.Repeat("s", 32)

	// start returns the id of the request the identity provider would receive.
	start := func() string {
		redirect, err := s.Start(ctx, id, secret, "")
		require.NoError(t, err)
		u, err := url.Parse(redirect)
		require.NoError(t, err)
		packed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
		require.NoError(t, err)
		doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
		require.NoError(t, err)
		return regexp.MustCompile(`ID="([^"]+)"`).FindStringSubmatch(string(doc))[1]
	}
	answer := func(requestId, assertionId, audience string) []byte {
		until := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
		assertion := etree.NewDocument()
		require.NoError(t, assertion.ReadFromString(fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">alice-id</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>`,
			assertionId, time.Now().UTC().Format(time.RFC3339), issuer, requestId, sp.ACS, until, until, audience)))
		signer, err := dsig.NewSigningContext(key, [][]byte{der})
		require.NoError(t, err)
		signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		signed, err := signer.SignEnveloped(assertion.Root())
		require.NoError(t, err)
		resp := etree.NewDocument()
		require.NoError(t, resp.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0" Destination="%s" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`, sp.ACS, requestId)))
		resp.Root().AddChild(signed)
		out, err := resp.WriteToBytes()
		require.NoError(t, err)
		return out
	}
	refusedLogin := func(name, secret string, doc []byte) {
		t.Helper()
		account, _, err := s.Finish(ctx, id, secret, doc)
		assert.ErrorIs(t, err, ErrRefused, name)
		assert.Empty(t, account, name)
	}

	req := start()
	good := answer(req, "_a1", sp.EntityId)
	refusedLogin("another audience", secret, answer(req, "_a0", "https://other.example.com"))
	refusedLogin("unsolicited", secret, answer("_never", "_a0", sp.EntityId))
	refusedLogin("another browser", strings.Repeat("x", 32), good)
	setState("inactive")
	refusedLogin("deactivated", secret, good)
	setState("active-public")
	first, created, err := s.Finish(ctx, id, secret, good)
	require.NoError(t, err, "refusals did not use up the request")
	assert.NotEmpty(t, first)
	refusedLogin("replayed response", secret, good)
	refusedLogin("replayed assertion for a new request", secret, answer(start(), "_a1", sp.EntityId))

	again, createdAgain, err := s.Finish(ctx, id, secret, answer(start(), "_a2", sp.EntityId))
	require.NoError(t, err)
	assert.Equal(t, first, again, "the same subject is the same account")
	assert.True(t, created)
	assert.False(t, createdAgain)

	_, _, err = s.Finish(ctx, "amsaml_nobody", secret, good)
	assert.ErrorIs(t, err, ErrRefused)
}
