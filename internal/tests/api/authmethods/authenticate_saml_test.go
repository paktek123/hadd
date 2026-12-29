// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods_test

import (
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/api/authtokens"
	"github.com/paktek123/hadd/api/users"
	"github.com/paktek123/hadd/internal/auth/saml/metadata"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuthenticate_Saml drives a SAML login through the controller: the API
// commands, the browser routes, and a request made with the token.
func TestAuthenticate_Saml(t *testing.T) {
	eventConfig := event.TestEventerConfig(t, "TestAuthenticateSaml", event.TestWithAuditSink(t), event.TestWithObservationSink(t))
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestAuthenticateSaml", event.WithEventerConfig(&eventConfig.EventerConfig)))
	tcConfig, err := config.DevController()
	require.NoError(t, err)
	tcConfig.Eventing = &eventConfig.EventerConfig
	tc := controller.NewTestController(t, &controller.TestControllerOpts{Config: tcConfig})
	defer tc.Shutdown()
	ctx := tc.Context()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	const issuer, public = "https://idp.example.com", "https://hadd.example.com"
	rw := db.New(tc.DbConn())
	store, err := samlstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	id, err := store.CreateAuthMethod(ctx, "global", "corp", public,
		metadata.IdP{EntityId: issuer, SSOURL: issuer + "/sso", Certificates: []*x509.Certificate{cert}})
	require.NoError(t, err)
	methods := authmethods.NewClient(tc.Client())

	// A new method is inactive and no API activates one yet.
	_, err = methods.Authenticate(ctx, id, "start", nil)
	require.ErrorContains(t, err, "inactive")
	_, err = rw.Exec(ctx, `update auth_saml_method set state = 'active-public' where public_id = ?`, []any{id})
	require.NoError(t, err)

	accountId, _, err := store.UpsertAccount(ctx, id, issuer, "alice-id", "alice@example.com", "")
	require.NoError(t, err)
	admin := tc.Client().Clone()
	admin.SetToken(tc.Token().Token)
	usersClient := users.NewClient(admin)
	user, err := usersClient.Create(ctx, "global")
	require.NoError(t, err)
	_, err = usersClient.AddAccounts(ctx, user.Item.Id, user.Item.Version, []string{accountId})
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(eventConfig.AuditEvents.Name(), nil, 0o600))
	started, err := methods.Authenticate(ctx, id, "start", nil)
	require.NoError(t, err)
	authURL, pollToken := started.Attributes["auth_url"].(string), started.Attributes["token_id"].(string)
	require.True(t, strings.HasPrefix(authURL, public+"/v1/auth-methods/"+id+":authenticate:begin?"))
	pending, err := methods.Authenticate(ctx, id, "token", map[string]any{"token_id": pollToken})
	require.NoError(t, err)
	assert.Equal(t, "unknown", pending.Attributes["status"])

	// The browser. The public address stands for the test listener.
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type answer struct {
		status  int
		header  http.Header
		cookies []*http.Cookie
		body    string
	}
	do := func(method, target, origin string, cookie *http.Cookie, form url.Values) answer {
		req, err := http.NewRequestWithContext(ctx, method, strings.Replace(target, public, tc.ApiAddrs()[0], 1), strings.NewReader(form.Encode()))
		require.NoError(t, err)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := browser.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return answer{status: resp.StatusCode, header: resp.Header, cookies: resp.Cookies(), body: string(body)}
	}

	begun := do(http.MethodGet, authURL, "", nil, nil)
	require.Equal(t, http.StatusFound, begun.status, begun.body)
	require.Len(t, begun.cookies, 1)
	cookie := begun.cookies[0]
	location, err := url.Parse(begun.header.Get("Location"))
	require.NoError(t, err)
	packed, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLRequest"))
	require.NoError(t, err)
	doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
	require.NoError(t, err)
	requestId := regexp.MustCompile(`ID="([^"]+)"`).FindStringSubmatch(string(doc))[1]

	base := public + "/v1/auth-methods/" + id
	acs, until := base+":authenticate:callback", time.Now().Add(5*time.Minute).UTC().Format(time.RFC3339)
	assertion := etree.NewDocument()
	require.NoError(t, assertion.ReadFromString(fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">alice-id</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>`,
		time.Now().UTC().Format(time.RFC3339), issuer, requestId, acs, until, until, base)))
	signer, err := dsig.NewSigningContext(key, [][]byte{der})
	require.NoError(t, err)
	signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := signer.SignEnveloped(assertion.Root())
	require.NoError(t, err)
	response := etree.NewDocument()
	require.NoError(t, response.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0" Destination="%s" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`, acs, requestId)))
	response.Root().AddChild(signed)
	raw, err := response.WriteToBytes()
	require.NoError(t, err)
	encoded := base64.StdEncoding.EncodeToString(raw)

	// The identity provider posts from its own origin.
	page := do(http.MethodPost, acs, issuer, cookie, url.Values{"SAMLResponse": {encoded}})
	require.Equal(t, http.StatusOK, page.status, page.body)
	assert.Equal(t, "same-origin", page.header.Get("Referrer-Policy"))
	assert.Equal(t, "DENY", page.header.Get("X-Frame-Options"))
	assert.Contains(t, strings.Join(page.header.Values("Content-Security-Policy"), "; "), "frame-ancestors 'none'",
		"the listener's default headers do not replace the page's")
	assert.Contains(t, page.header.Get("Content-Type"), "text/html")
	assert.NotContains(t, page.body, started.Attributes["code"].(string))
	confirm := regexp.MustCompile(`name="confirm" value="([^"]+)"`).FindStringSubmatch(page.body)[1]

	confirmed := do(http.MethodPost, base+":authenticate:confirm", public, cookie, url.Values{"confirm": {confirm}, "code": {started.Attributes["code"].(string)}})
	require.Equal(t, http.StatusOK, confirmed.status, confirmed.body)

	result, err := methods.Authenticate(ctx, id, "token", map[string]any{"token_id": pollToken})
	require.NoError(t, err)
	token := new(authtokens.AuthToken)
	require.NoError(t, json.Unmarshal(result.GetRawAttributes(), token))
	require.NotEmpty(t, token.Token)
	assert.Equal(t, accountId, token.AccountId)

	// The token works on later requests.
	alice := tc.Client().Clone()
	alice.SetToken(token.Token)
	own, err := authtokens.NewClient(alice).Read(ctx, token.Id)
	require.NoError(t, err)
	assert.Equal(t, user.Item.Id, own.Item.UserId)

	for _, sink := range []string{eventConfig.AuditEvents.Name(), eventConfig.ObservationEvents.Name()} {
		logged, err := os.ReadFile(sink)
		require.NoError(t, err)
		sealed, err := url.Parse(authURL)
		require.NoError(t, err)
		for name, value := range map[string]string{
			"poll token": pollToken, "begin value": sealed.Query().Get("request"), "confirm value": confirm,
			"response": encoded, "auth token": token.Token, "cookie": cookie.Value,
		} {
			assert.NotContains(t, string(logged), value, "%s in %s", name, sink)
		}
	}
}
