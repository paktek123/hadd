// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlhttp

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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/auth/saml/metadata"
	"github.com/paktek123/hadd/internal/auth/saml/samlflow"
	"github.com/paktek123/hadd/internal/auth/saml/samllogin"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandler(t *testing.T) {
	ctx := context.Background()
	eventConfig := event.TestEventerConfig(t, "TestHandler", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestHandler", event.WithEventerConfig(&eventConfig.EventerConfig)))
	t.Cleanup(func() { event.TestResetSystEventer(t) })
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	org, _ := iam.TestScopes(t, iamRepo)
	methods, err := samlstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	state, err := samlflow.NewStore(ctx, rw)
	require.NoError(t, err)
	login, err := samllogin.New(ctx, methods, state)
	require.NoError(t, err)
	tokens, err := authtoken.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	h, err := New(ctx, login, methods, tokens, iamRepo, kmsCache)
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
	_, err = h.Begin(ctx, id, "192.0.2.7")
	assert.ErrorIs(t, err, samllogin.ErrRefused)
	setState("active-public")
	m, err := methods.LookupAuthMethod(ctx, id)
	require.NoError(t, err)
	sp := samllogin.ServiceProvider(m)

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

	// browse follows the client's URL and returns the browser's cookie and the
	// id of the request the identity provider receives.
	browse := func(target string) (*http.Cookie, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
		u, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		packed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
		require.NoError(t, err)
		doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
		require.NoError(t, err)
		require.Len(t, rec.Result().Cookies(), 1)
		return rec.Result().Cookies()[0], regexp.MustCompile(`ID="([^"]+)"`).FindStringSubmatch(string(doc))[1]
	}
	post := func(step, origin string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, methodURL(m, step), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	started, err := h.Begin(ctx, id, "192.0.2.7")
	require.NoError(t, err)
	cookie, requestId := browse(started.URL)
	assert.True(t, cookie.Secure && cookie.HttpOnly)
	response := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(answer(requestId, "_h1", sp.EntityId))}}

	// The account is not linked to a user yet: nothing may vivify one, and no
	// token exists before confirmation.
	accountId, _, err := methods.UpsertAccount(ctx, id, issuer, "alice-id", "", "")
	require.NoError(t, err)
	user := iam.TestUser(t, iamRepo, org.PublicId)
	_, err = iamRepo.AddUserAccounts(ctx, user.PublicId, user.Version, []string{accountId})
	require.NoError(t, err)

	assert.Equal(t, http.StatusUnauthorized, post("callback", "", nil, response).Code, "no cookie")
	page := post("callback", "https://idp.example.com", cookie, response)
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	assert.Contains(t, page.Body.String(), "192.0.2.7")
	assert.NotContains(t, page.Body.String(), started.Code, "the user has to see it in the client")
	assert.Contains(t, page.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")
	confirm := url.Values{"confirm": {regexp.MustCompile(`name="confirm" value="([^"]+)"`).FindStringSubmatch(page.Body.String())[1]}}
	// Typed by hand: any case, without the separator.
	confirm.Set("code", strings.ToLower(strings.ReplaceAll(started.Code, "-", " ")))

	at, err := h.Poll(ctx, id, started.PollToken)
	require.NoError(t, err)
	assert.Nil(t, at, "no token before the user confirms")

	other, err := h.Begin(ctx, id, "198.51.100.1")
	require.NoError(t, err)
	otherCookie, _ := browse(other.URL)
	// What a browser sends as Origin when it submits the form of the page: the
	// page's Referrer-Policy decides it (Fetch standard, "append a request
	// Origin header").
	policy := page.Header().Get("Referrer-Policy")
	require.Equal(t, "same-origin", policy)
	browserOrigin := "https://hadd.example.com"
	if policy == "no-referrer" {
		browserOrigin = "null"
	}
	assert.Equal(t, http.StatusUnauthorized, post("confirm", "null", cookie, confirm).Code, "an opaque origin")

	assert.Equal(t, http.StatusUnauthorized, post("confirm", "", otherCookie, confirm).Code, "another browser")
	assert.Equal(t, http.StatusUnauthorized, post("confirm", "https://evil.example.com", cookie, confirm).Code, "another site")
	beginValue := strings.SplitN(cookie.Value, ".", 2)[1]
	_, err = h.Poll(ctx, id, beginValue)
	assert.Error(t, err, "the value in the link cannot collect the token")

	// Login fixation: somebody who learns a client's link opens it, signs in as
	// themselves and confirms, so that the client would act as them. They do not
	// see the code that client shows.
	for _, guess := range []string{"", "BBBB-BBBB", other.Code} {
		wrong := url.Values{"confirm": confirm["confirm"], "code": {guess}}
		assert.Equal(t, http.StatusUnauthorized, post("confirm", browserOrigin, cookie, wrong).Code, "code %q", guess)
	}
	at, err = h.Poll(ctx, id, started.PollToken)
	require.NoError(t, err)
	assert.Nil(t, at, "no token without the code")

	setState("inactive")
	assert.Equal(t, http.StatusUnauthorized, post("confirm", browserOrigin, cookie, confirm).Code, "deactivated before confirming")
	setState("active-public")
	require.Equal(t, http.StatusOK, post("confirm", browserOrigin, cookie, confirm).Code)
	setState("inactive")
	_, err = h.Poll(ctx, id, started.PollToken)
	assert.ErrorIs(t, err, samllogin.ErrRefused, "deactivated before the token was collected")
	setState("active-public")
	at, err = h.Poll(ctx, id, started.PollToken)
	require.NoError(t, err)
	require.NotNil(t, at)
	assert.Equal(t, accountId, at.GetAuthAccountId())
	assert.NotEmpty(t, at.GetToken())
	again, err := h.Poll(ctx, id, started.PollToken)
	require.NoError(t, err)
	assert.Nil(t, again, "a token is collected once")
	assert.NotEqual(t, http.StatusOK, post("confirm", "", cookie, confirm).Code, "confirmed once")

	logged, err := os.ReadFile(eventConfig.AuditEvents.Name())
	require.NoError(t, err)
	for _, want := range []string{
		"saml-response-accepted auth_method=" + id + " account=" + accountId + " account_created=false",
		"saml-login-confirmed auth_method=" + id + " account=" + accountId + " user=" + user.PublicId + " auth_token=" + at.GetPublicId(),
		"saml-login-refused auth_method=" + id + " step=confirm",
		"wrong code",
		"cross-origin confirmation",
	} {
		assert.Contains(t, string(logged), want)
	}
	for _, secret := range []string{started.Code, started.PollToken, confirm.Get("confirm"), cookie.Value, response.Get("SAMLResponse"), "alice-id"} {
		assert.NotContains(t, string(logged), secret)
	}

	h.clock = func() time.Time { return time.Now().Add(lifetime + time.Minute) }
	_, err = h.Poll(ctx, id, started.PollToken)
	assert.Error(t, err, "expired")
}

func TestOriginOf(t *testing.T) {
	for apiURL, want := range map[string]string{
		"https://hadd.example.com":          "https://hadd.example.com",
		"https://Hadd.Example.com:443/base": "https://hadd.example.com",
		"https://hadd.example.com:9200":     "https://hadd.example.com:9200",
		"https://hadd.example.com:4430":     "https://hadd.example.com:4430",
		"https://[2001:DB8::1]:443":         "https://[2001:db8::1]",
	} {
		assert.Equal(t, want, originOf(apiURL), apiURL)
	}
}
