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
	"github.com/paktek123/hadd/api/managedgroups"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/users"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuthenticate_Saml manages a SAML auth method and drives logins through
// the controller: the API commands, the browser routes, and a request made with
// the token.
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

	const issuer, public = "https://idp.example.com", "https://hadd.example.com"
	rw := db.New(tc.DbConn())
	store, err := samlstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	admin := tc.Client().Clone()
	admin.SetToken(tc.Token().Token)
	adminMethods := authmethods.NewClient(admin)
	methods := authmethods.NewClient(tc.Client())

	idpMetadata := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
		issuer, base64.StdEncoding.EncodeToString(der), issuer)

	// Creating needs both attributes, and an https address.
	_, err = adminMethods.Create(ctx, "saml", "global", authmethods.WithSamlAuthMethodIdpMetadata(idpMetadata))
	require.ErrorContains(t, err, "api_url_prefix")
	_, err = adminMethods.Create(ctx, "saml", "global", authmethods.WithSamlAuthMethodApiUrlPrefix("http://hadd.example.com"), authmethods.WithSamlAuthMethodIdpMetadata(idpMetadata))
	require.ErrorContains(t, err, "api_url_prefix")
	_, err = adminMethods.Create(ctx, "saml", "global", authmethods.WithSamlAuthMethodApiUrlPrefix(public), authmethods.WithSamlAuthMethodIdpMetadata("<nothing/>"))
	require.ErrorContains(t, err, "idp_metadata")
	// Not without permission.
	_, err = methods.Create(ctx, "saml", "global", authmethods.WithSamlAuthMethodApiUrlPrefix(public), authmethods.WithSamlAuthMethodIdpMetadata(idpMetadata))
	require.Error(t, err)

	created, err := adminMethods.Create(ctx, "saml", "global", authmethods.WithName("corp"), authmethods.WithDescription("the company"),
		authmethods.WithSamlAuthMethodApiUrlPrefix(public+"/"), authmethods.WithSamlAuthMethodIdpMetadata(idpMetadata),
		authmethods.WithSamlAuthMethodGroupsAttribute("memberOf"))
	require.NoError(t, err)
	id := created.Item.Id
	require.True(t, strings.HasPrefix(id, "amsaml_"), id)
	assert.Equal(t, "saml", created.Item.Type)
	assert.Equal(t, "inactive", created.Item.Attributes["state"])
	assert.Equal(t, public, created.Item.Attributes["api_url_prefix"])
	assert.Equal(t, public+"/v1/auth-methods/"+id, created.Item.Attributes["entity_id"])
	assert.Equal(t, public+"/v1/auth-methods/"+id+":authenticate:callback", created.Item.Attributes["acs_url"])
	assert.Equal(t, issuer, created.Item.Attributes["idp_entity_id"])
	assert.Equal(t, issuer+"/sso", created.Item.Attributes["idp_sso_url"])
	assert.Len(t, created.Item.Attributes["idp_certificates"], 1)
	assert.NotContains(t, created.Item.Attributes, "idp_metadata")
	assert.Equal(t, "memberOf", created.Item.Attributes["groups_attribute"])
	assert.ElementsMatch(t, []string{"no-op", "read", "delete", "change-state", "authenticate"}, created.Item.AuthorizedActions)
	_, err = adminMethods.Create(ctx, "saml", "global", authmethods.WithName("corp"),
		authmethods.WithSamlAuthMethodApiUrlPrefix(public), authmethods.WithSamlAuthMethodIdpMetadata(idpMetadata))
	require.ErrorContains(t, err, "already in use")

	_, err = adminMethods.Update(ctx, id, created.Item.Version, authmethods.WithName("other"))
	require.ErrorContains(t, err, "cannot be updated")

	// A new method is inactive, and anonymous users do not see it.
	_, err = methods.Authenticate(ctx, id, "start", nil)
	require.ErrorContains(t, err, "inactive")
	listed := func(c *authmethods.Client) *authmethods.AuthMethod {
		list, err := c.List(ctx, "global")
		require.NoError(t, err)
		for _, item := range list.Items {
			if item.Id == id {
				return item
			}
		}
		return nil
	}
	require.NotNil(t, listed(adminMethods))
	assert.Nil(t, listed(methods))

	_, err = adminMethods.ChangeState(ctx, id, created.Item.Version, "on")
	require.ErrorContains(t, err, "state")
	_, err = adminMethods.ChangeState(ctx, id, created.Item.Version+1, "active-public")
	require.Error(t, err)
	active, err := adminMethods.ChangeState(ctx, id, created.Item.Version, "active-public")
	require.NoError(t, err)
	assert.Equal(t, "active-public", active.Item.Attributes["state"])

	// The listing gives the same as a read.
	read, err := adminMethods.Read(ctx, id)
	require.NoError(t, err)
	inList := listed(adminMethods)
	require.NotNil(t, inList)
	assert.Equal(t, read.Item.Attributes, inList.Attributes)
	assert.Equal(t, "corp", inList.Name)
	assert.Equal(t, "the company", inList.Description)
	assert.Equal(t, read.Item.Version, inList.Version)
	require.NotNil(t, listed(methods))

	accountId, _, err := store.UpsertAccount(ctx, id, issuer, "alice-id", "alice@example.com", "")
	require.NoError(t, err)
	usersClient := users.NewClient(admin)
	user, err := usersClient.Create(ctx, "global")
	require.NoError(t, err)
	_, err = usersClient.AddAccounts(ctx, user.Item.Id, user.Item.Version, []string{accountId})
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(eventConfig.AuditEvents.Name(), nil, 0o600))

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

	// Managed groups filter the groups of the assertion. A method without a
	// groups attribute can have none.
	managed := managedgroups.NewClient(admin)
	plain, err := adminMethods.Create(ctx, "saml", "global", authmethods.WithName("no groups"),
		authmethods.WithSamlAuthMethodApiUrlPrefix(public), authmethods.WithSamlAuthMethodIdpMetadata(idpMetadata))
	require.NoError(t, err)
	_, err = managed.Create(ctx, plain.Item.Id, managedgroups.WithSamlManagedGroupFilter(`"admins" in "/groups"`))
	require.ErrorContains(t, err, "no groups_attribute")
	none, err := managed.List(ctx, plain.Item.Id)
	require.NoError(t, err)
	assert.Empty(t, none.Items)
	_, err = managed.Create(ctx, id, managedgroups.WithSamlManagedGroupFilter(`not a filter`))
	require.Error(t, err)
	admins, err := managed.Create(ctx, id, managedgroups.WithName("admins"), managedgroups.WithSamlManagedGroupFilter(`"admins" in "/groups"`))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(admins.Item.Id, "mgsaml_"), admins.Item.Id)
	assert.Equal(t, "saml", admins.Item.Type)
	staff, err := managed.Create(ctx, id, managedgroups.WithName("staff"), managedgroups.WithSamlManagedGroupFilter(`"contractors" not in "/groups"`))
	require.NoError(t, err)
	members := func(groupId string) []string {
		read, err := managed.Read(ctx, groupId)
		require.NoError(t, err)
		return read.Item.MemberIds
	}
	rolesClient := roles.NewClient(admin)
	role, err := rolesClient.Create(ctx, "global")
	require.NoError(t, err)
	withPrincipal, err := rolesClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{admins.Item.Id})
	require.NoError(t, err)
	_, err = rolesClient.AddGrants(ctx, role.Item.Id, withPrincipal.Item.Version, []string{"ids=*;type=role;actions=list,read"})
	require.NoError(t, err)
	groupsOf := map[string][]string{"alice-id": {"admins", "eng"}}
	logins := 0

	// login signs the subject in: the client's start, the browser, and the
	// identity provider. It returns the answer to the confirmation and the
	// values that must not be logged.
	login := func(subject string) (answer, string, map[string]string) {
		started, err := methods.Authenticate(ctx, id, "start", nil)
		require.NoError(t, err)
		authURL, pollToken := started.Attributes["auth_url"].(string), started.Attributes["token_id"].(string)
		require.True(t, strings.HasPrefix(authURL, public+"/v1/auth-methods/"+id+":authenticate:begin?"))
		pending, err := methods.Authenticate(ctx, id, "token", map[string]any{"token_id": pollToken})
		require.NoError(t, err)
		assert.Equal(t, "unknown", pending.Attributes["status"])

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
		logins++
		var statement string
		if groups, ok := groupsOf[subject]; ok {
			var values string
			for _, g := range groups {
				values += "<saml:AttributeValue>" + g + "</saml:AttributeValue>"
			}
			statement = `<saml:AttributeStatement><saml:Attribute Name="memberOf">` + values + `</saml:Attribute></saml:AttributeStatement>`
		}
		assertion := etree.NewDocument()
		require.NoError(t, assertion.ReadFromString(fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a%s%d" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>%s</saml:Assertion>`,
			subject, logins, time.Now().UTC().Format(time.RFC3339), issuer, subject, requestId, acs, until, until, base, statement)))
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
		sealed, err := url.Parse(authURL)
		require.NoError(t, err)
		return confirmed, pollToken, map[string]string{
			"poll token": pollToken, "begin value": sealed.Query().Get("request"), "confirm value": confirm,
			"response": encoded, "cookie": cookie.Value,
		}
	}
	tokenOf := func(pollToken string) *authtokens.AuthToken {
		result, err := methods.Authenticate(ctx, id, "token", map[string]any{"token_id": pollToken})
		require.NoError(t, err)
		token := new(authtokens.AuthToken)
		require.NoError(t, json.Unmarshal(result.GetRawAttributes(), token))
		require.NotEmpty(t, token.Token)
		return token
	}

	confirmed, pollToken, secrets := login("alice-id")
	require.Equal(t, http.StatusOK, confirmed.status, confirmed.body)

	token := tokenOf(pollToken)
	assert.Equal(t, accountId, token.AccountId)
	secrets["auth token"] = token.Token

	// The token works on later requests.
	alice := tc.Client().Clone()
	alice.SetToken(token.Token)
	own, err := authtokens.NewClient(alice).Read(ctx, token.Id)
	require.NoError(t, err)
	assert.Equal(t, user.Item.Id, own.Item.UserId)

	// The assertion's groups decide membership, and membership grants.
	assert.Equal(t, []string{accountId}, members(admins.Item.Id))
	assert.Equal(t, []string{accountId}, members(staff.Item.Id))
	_, err = roles.NewClient(alice).List(ctx, "global")
	require.NoError(t, err)

	// The next sign-in replaces the memberships. Without the attribute no
	// filter matches, not even a negative one.
	delete(groupsOf, "alice-id")
	confirmed, _, _ = login("alice-id")
	require.Equal(t, http.StatusOK, confirmed.status, confirmed.body)
	assert.Empty(t, members(admins.Item.Id))
	assert.Empty(t, members(staff.Item.Id))
	_, err = roles.NewClient(alice).List(ctx, "global")
	require.Error(t, err)

	// Update, list page by page, refresh and delete.
	updated, err := managed.Update(ctx, staff.Item.Id, staff.Item.Version, managedgroups.WithSamlManagedGroupFilter(`"eng" in "/groups"`))
	require.NoError(t, err)
	assert.Equal(t, `"eng" in "/groups"`, updated.Item.Attributes["filter"])
	assert.Equal(t, "staff", updated.Item.Name)
	all, err := managed.List(ctx, id, managedgroups.WithPageSize(1))
	require.NoError(t, err)
	require.Len(t, all.Items, 2)
	_, err = managed.Delete(ctx, staff.Item.Id)
	require.NoError(t, err)
	refreshed, err := managed.List(ctx, id, managedgroups.WithListToken(all.ListToken), managedgroups.WithPageSize(1))
	require.NoError(t, err)
	assert.Contains(t, refreshed.RemovedIds, staff.Item.Id)

	for _, sink := range []string{eventConfig.AuditEvents.Name(), eventConfig.ObservationEvents.Name()} {
		logged, err := os.ReadFile(sink)
		require.NoError(t, err)
		for name, value := range secrets {
			assert.NotContains(t, string(logged), value, "%s in %s", name, sink)
		}
	}

	// An account no user has cannot sign in while the method is not primary.
	refused, _, _ := login("bob-id")
	assert.Equal(t, http.StatusUnauthorized, refused.status, refused.body)

	// As the scope's primary method it makes a user on first login, who has
	// the account's login name.
	_, err = scopes.NewClient(admin).Update(ctx, "global", 0, scopes.WithAutomaticVersioning(true), scopes.WithPrimaryAuthMethodId(id))
	require.NoError(t, err)
	assert.True(t, listed(adminMethods).IsPrimary)
	read, err = adminMethods.Read(ctx, id)
	require.NoError(t, err)
	assert.True(t, read.Item.IsPrimary)
	confirmed, pollToken, _ = login("carol-id")
	require.Equal(t, http.StatusOK, confirmed.status, confirmed.body)
	carol := tokenOf(pollToken)
	carolUser, err := usersClient.Read(ctx, carol.UserId)
	require.NoError(t, err)
	assert.Equal(t, "carol-id", carolUser.Item.LoginName)
	assert.Equal(t, carol.AccountId, carolUser.Item.PrimaryAccountId)

	// Inactive again, no login starts. Deleting removes the method.
	_, err = adminMethods.ChangeState(ctx, id, 0, "inactive", authmethods.WithAutomaticVersioning(true))
	require.NoError(t, err)
	_, err = methods.Authenticate(ctx, id, "start", nil)
	require.ErrorContains(t, err, "inactive")
	_, err = adminMethods.Delete(ctx, id)
	require.NoError(t, err)
	_, err = adminMethods.Read(ctx, id)
	require.Error(t, err)
	assert.Nil(t, listed(adminMethods))
}
