// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package upstream

import (
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var dial = (&net.Dialer{}).DialContext

func through(t *testing.T, u *Upstream, client http.Header) (int, string) {
	t.Helper()
	t.Cleanup(u.Close)
	proxy := httptest.NewServer(&httputil.ReverseProxy{Rewrite: u.Rewrite, Transport: u.Transport()})
	t.Cleanup(proxy.Close)
	req, err := http.NewRequest(http.MethodGet, proxy.URL+"/p?q=1", nil)
	require.NoError(t, err)
	req.Header = client
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

func application() (*httptest.Server, *int) {
	calls := 0
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprintf(w, "%s|%s|%q|%q", r.Host, r.URL.RequestURI(), r.Header.Values("Authorization"), r.Header.Get("Proxy-Authorization"))
	})), &calls
}

func ca(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

func TestInjects(t *testing.T) {
	app, _ := application()
	defer app.Close()
	for name, tc := range map[string]struct {
		cred *Credential
		want string
	}{
		"basic":  {&Credential{Username: "test", Password: "test-password"}, `["Basic dGVzdDp0ZXN0LXBhc3N3b3Jk"]`},
		"bearer": {&Credential{Token: "test-token"}, `["Bearer test-token"]`},
		"none":   {nil, `["client"]`},
	} {
		t.Run(name, func(t *testing.T) {
			// example.com is a name in the test server certificate.
			u, err := New(Config{Address: app.Listener.Addr().String(), ServerName: "example.com", CA: ca(app), Credential: tc.cred, DialContext: dial})
			require.NoError(t, err)
			status, body := through(t, u, http.Header{
				"Authorization":       {"client"},
				"Proxy-Authorization": {"client"},
				// Naming the header here must not remove the injected one.
				"Connection": {"Authorization"},
			})
			assert.Equal(t, http.StatusOK, status)
			if tc.cred == nil {
				// The client's own header was named in Connection.
				tc.want = `[]`
			}
			_, port, err := net.SplitHostPort(app.Listener.Addr().String())
			require.NoError(t, err)
			assert.Equal(t, `example.com:`+port+`|/p?q=1|`+tc.want+`|""`, body)
		})
	}
}

func TestVerifiesTheApplication(t *testing.T) {
	app, calls := application()
	defer app.Close()
	for name, cfg := range map[string]Config{
		"system roots":      {ServerName: "example.com"},
		"wrong server name": {ServerName: "other.test", CA: ca(app)},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.Address, cfg.DialContext = app.Listener.Addr().String(), dial
			cfg.Credential = &Credential{Token: "test-token"}
			u, err := New(cfg)
			require.NoError(t, err)
			status, _ := through(t, u, http.Header{})
			assert.Equal(t, http.StatusBadGateway, status)
		})
	}
	assert.Zero(t, *calls)
}

func TestHostCarriesANonDefaultPort(t *testing.T) {
	for _, tc := range []struct {
		scheme, address, serverName, want string
	}{
		{"", "a.test:443", "", "a.test"},
		{"", "a.test:8443", "", "a.test:8443"},
		{"", "a.test:80", "", "a.test:80"},
		{"http", "a.test:80", "", "a.test"},
		{"http", "a.test:443", "", "a.test:443"},
		{"", "10.0.0.1:8443", "a.test", "a.test:8443"},
		{"", "[2001:db8::1]:443", "", "[2001:db8::1]"},
		{"", "[2001:db8::1]:8443", "", "[2001:db8::1]:8443"},
	} {
		u, err := New(Config{Scheme: tc.scheme, Address: tc.address, ServerName: tc.serverName, DialContext: dial})
		require.NoError(t, err)
		pr := &httputil.ProxyRequest{In: httptest.NewRequest("GET", "/", nil), Out: httptest.NewRequest("GET", "/", nil)}
		u.Rewrite(pr)
		assert.Equal(t, tc.want, pr.Out.Host, "%s %s %s", tc.scheme, tc.address, tc.serverName)
	}
}

func TestNewRefuses(t *testing.T) {
	ok := Config{Address: "a.test:443", DialContext: dial}
	for name, change := range map[string]func(*Config){
		"scheme":             func(c *Config) { c.Scheme = "ftp" },
		"no port":            func(c *Config) { c.Address = "a.test" },
		"no dialer":          func(c *Config) { c.DialContext = nil },
		"credential on http": func(c *Config) { c.Scheme, c.Credential = "http", &Credential{Token: "test-token"} },
		"CA on http":         func(c *Config) { c.Scheme, c.CA = "http", []byte("x") },
		"bad CA":             func(c *Config) { c.CA = []byte("x") },
		"bad server name":    func(c *Config) { c.ServerName = "a.test/x" },
		"empty credential":   func(c *Config) { c.Credential = &Credential{} },
		"both kinds":         func(c *Config) { c.Credential = &Credential{Username: "test", Password: "test", Token: "test-token"} },
		"no password":        func(c *Config) { c.Credential = &Credential{Username: "test"} },
		"colon in user":      func(c *Config) { c.Credential = &Credential{Username: "a:b", Password: "test"} },
		"line break":         func(c *Config) { c.Credential = &Credential{Token: "test-token\r\nX: y"} },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := ok
			change(&cfg)
			u, err := New(cfg)
			require.Error(t, err)
			assert.Nil(t, u)
			assert.NotContains(t, err.Error(), "test-token")
		})
	}
}

func TestFormattingHidesTheCredential(t *testing.T) {
	cred := &Credential{Token: "test-token"}
	u, err := New(Config{Address: "a.test:443", Credential: cred, DialContext: dial})
	require.NoError(t, err)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assert.NotContains(t, fmt.Sprintf(verb, u), "test-token", verb)
		assert.NotContains(t, fmt.Sprintf(verb, cred), "test-token", verb)
	}
}
