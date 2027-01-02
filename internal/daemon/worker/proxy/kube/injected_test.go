// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

const testSessionId = "s_1234567890"

// testSessionCert builds a certificate as session.newCert does.
func testSessionCert(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: testSessionId},
		DNSNames:              []string{testSessionId},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	require.NoError(t, err)
	return der, key
}

type apiServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func newApiServer(t *testing.T) *apiServer {
	t.Helper()
	s := &apiServer{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, r.Clone(context.Background()))
		s.bodies = append(s.bodies, string(body))
		s.mu.Unlock()
		if r.Header.Get("Upgrade") != "" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + r.Header.Get("Upgrade") + "\r\n\r\n")
			_ = brw.Flush()
			line, _ := brw.ReadString('\n')
			_, _ = conn.Write([]byte("echo " + line))
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *apiServer) seen() ([]*http.Request, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests, s.bodies
}

// startInjector serves one connection and returns the client end of it.
func startInjector(t *testing.T, api *apiServer, der []byte, key ed25519.PrivateKey, change func(*injectedConfig)) net.Conn {
	t.Helper()
	cfg := injectedConfig{
		Config: Config{
			Address:    api.Listener.Addr().String(),
			CAPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
			ServerName: "example.com",
		},
		Certificate: der,
		PrivateKey:  key,
		Token:       "injected-token",
		Expiration:  time.Now().Add(time.Hour),
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", api.Listener.Addr().String())
		},
		SessionId:    testSessionId,
		ConnectionId: "sc_1234567890",
		Audit:        func(context.Context, auditRecord) error { return nil },
	}
	if change != nil {
		change(&cfg)
	}
	inj, err := newInjector(cfg)
	require.NoError(t, err)
	client, server := net.Pipe()
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		serveOverPipe(ctx, inj, server)
	}()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		<-done
	})
	return client
}

func clientTls(t *testing.T, der []byte, key ed25519.PrivateKey) *tls.Config {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{
		RootCAs:      roots,
		ServerName:   testSessionId,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func clientFor(conn net.Conn, cfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext:     func(context.Context, string, string) (net.Conn, error) { return conn, nil },
			TLSClientConfig: cfg,
		},
	}
}

func TestInjectorReplacesClientCredentials(t *testing.T) {
	api := newApiServer(t)
	der, key := testSessionCert(t)
	client := clientFor(startInjector(t, api, der, key, nil), clientTls(t, der, key))

	req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:1/api/v1/namespaces/a/pods?watch=true", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer mine")
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("X-Remote-User", "admin")
	req.Header.Set("Sec-Websocket-Protocol", "v5.channel.k8s.io, base64url.bearer.authorization.k8s.io.bWluZQ")
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusOK, res.StatusCode)

	requests, _ := api.seen()
	require.Len(t, requests, 1)
	got := requests[0]
	assert.Equal(t, []string{"Bearer injected-token"}, got.Header.Values("Authorization"))
	assert.Empty(t, got.Header.Get("Cookie"))
	assert.Empty(t, got.Header.Get("X-Remote-User"))
	assert.Equal(t, "v5.channel.k8s.io", got.Header.Get("Sec-Websocket-Protocol"))
	assert.Equal(t, "example.com", got.Host)
	assert.Equal(t, "watch=true", got.URL.RawQuery)
}

func TestInjectorRequiresTheSessionCertificate(t *testing.T) {
	api := newApiServer(t)
	der, key := testSessionCert(t)
	otherDer, otherKey := testSessionCert(t)
	for name, change := range map[string]func(*tls.Config){
		"none": func(c *tls.Config) { c.Certificates = nil },
		"another": func(c *tls.Config) {
			c.Certificates = []tls.Certificate{{Certificate: [][]byte{otherDer}, PrivateKey: otherKey}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := clientTls(t, der, key)
			change(cfg)
			res, err := clientFor(startInjector(t, api, der, key, nil), cfg).Get("https://127.0.0.1:1/api")
			if res != nil {
				res.Body.Close()
			}
			require.Error(t, err)
		})
	}
	requests, _ := api.seen()
	assert.Empty(t, requests)
}

func TestInjectorDoesNotTrustAnotherApiServer(t *testing.T) {
	api := newApiServer(t)
	der, key := testSessionCert(t)
	conn := startInjector(t, api, der, key, func(c *injectedConfig) { c.ServerName = "other.example.net" })
	res, err := clientFor(conn, clientTls(t, der, key)).Get("https://127.0.0.1:1/api")
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)
	requests, _ := api.seen()
	assert.Empty(t, requests)
}

// protoSecret is a Secret as kubectl sends it, with one annotation when
// annotation is set.
func protoSecret(secretType, annotation string) string {
	field := func(b []byte, num protowire.Number, v string) []byte {
		return protowire.AppendString(protowire.AppendTag(b, num, protowire.BytesType), v)
	}
	meta := field(nil, 1, "a")
	if annotation != "" {
		meta = field(meta, 12, string(field(field(nil, 1, annotation), 2, "admin")))
	}
	secret := field(field(nil, 1, string(meta)), 3, secretType)
	envelope := field(nil, 1, string(field(field(nil, 1, "v1"), 2, "Secret")))
	envelope = field(field(field(envelope, 2, string(secret)), 3, ""), 4, "")
	return "k8s\x00" + string(envelope)
}

func TestInjectorRefusesRequests(t *testing.T) {
	const secrets = "/api/v1/namespaces/a/secrets"
	json := map[string]string{"Content-Type": "application/json"}
	proto := map[string]string{"Content-Type": protobufType}
	cases := []struct {
		name, method, path, body string
		header                   map[string]string
	}{
		{name: "impersonation", method: "GET", path: "/api/v1/pods", header: map[string]string{"Impersonate-User": "admin"}},
		{name: "impersonation extra", method: "GET", path: "/api/v1/pods", header: map[string]string{"impersonate-extra-scopes": "x"}},
		{name: "h2c", method: "GET", path: "/api/v1/pods", header: map[string]string{"Connection": "Upgrade", "Upgrade": "h2c"}},
		{name: "token", method: "POST", path: "/api/v1/namespaces/a/serviceaccounts/b/token"},
		{name: "token of namespace status", method: "POST", path: "/api/v1/namespaces/status/serviceaccounts/b/token/"},
		{name: "escaped letter", method: "POST", path: "/api/v1/namespaces/a/serviceaccounts/b/%74oken"},
		{name: "dot segment", method: "GET", path: "/api/v1/namespaces/a/pods/../secrets"},
		{name: "empty segment", method: "POST", path: "/api/v1//secrets"},
		{name: "proxy prefix", method: "GET", path: "/api/v1/proxy/nodes/a"},
		{name: "write to a path that is no resource", method: "POST", path: "/version"},
		{name: "method", method: "TRACE", path: "/api"},
		{name: "csr", method: "POST", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests"},
		{name: "csr apply", method: "PATCH", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests/a", header: map[string]string{"Content-Type": "application/apply-patch+yaml"}, body: `{}`},
		{name: "csr apply parameter", method: "PATCH", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests/a", header: map[string]string{"Content-Type": "application/apply-patch+yaml; x"}, body: `{}`},
		{name: "csr apply cbor", method: "PATCH", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests/a", header: map[string]string{"Content-Type": "application/apply-patch+cbor"}, body: `{}`},
		{name: "csr merge parameter", method: "PATCH", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests/a", header: map[string]string{"Content-Type": "application/merge-patch+json; x"}, body: `{}`},
		{name: "csr unknown patch", method: "PATCH", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests/a", header: map[string]string{"Content-Type": "application/json"}, body: `{}`},
		{name: "csr patch without a type", method: "PATCH", path: "/apis/certificates.k8s.io/v1/certificatesigningrequests/a", body: `{}`},
		{name: "secret type parameter", method: "PATCH", path: secrets + "/a", header: map[string]string{"Content-Type": "application/apply-patch+yaml; x"}, body: `{}`},
		{name: "token secret", method: "POST", path: secrets, header: json, body: `{"type":"kubernetes.io/service-account-token"}`},
		{name: "token secret escaped", method: "POST", path: secrets, header: json, body: `{"type":"kubernetes.io\/service-account-token"}`},
		{name: "token secret repeated key", method: "POST", path: secrets, header: json, body: `{"type":"kubernetes.io/service-account-token","type":"Opaque"}`},
		{name: "bootstrap token", method: "POST", path: "/api/v1/namespaces/kube-system/secrets", header: json, body: `{"type":"bootstrap.kubernetes.io/token"}`},
		{name: "annotation patch", method: "PATCH", path: secrets + "/a", header: map[string]string{"Content-Type": "application/json-patch+json"}, body: `[{"op":"add","path":"/metadata/annotations/kubernetes.io~1service-account.name","value":"admin"}]`},
		{name: "yaml apply", method: "PATCH", path: secrets + "/a", header: map[string]string{"Content-Type": "application/apply-patch+yaml"}, body: "type: kubernetes.io/service-account-token\n"},
		{name: "protobuf", method: "POST", path: secrets, header: map[string]string{"Content-Type": "application/vnd.kubernetes.protobuf"}, body: "x"},
		{name: "protobuf token secret", method: "POST", path: secrets, header: proto, body: protoSecret("kubernetes.io/service-account-token", "")},
		{name: "protobuf bootstrap secret", method: "POST", path: secrets, header: proto, body: protoSecret("bootstrap.kubernetes.io/token", "")},
		{name: "protobuf annotation", method: "PUT", path: secrets + "/a", header: proto, body: protoSecret("Opaque", "kubernetes.io/service-account.name")},
		{name: "protobuf content type", method: "POST", path: secrets, header: proto, body: protoSecret("Opaque", "") + "\"\x10application/json"},
		{name: "no content type", method: "POST", path: secrets, body: `{}`},
		{name: "encoded", method: "POST", path: secrets, header: map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}, body: "x"},
		{name: "too large", method: "POST", path: secrets, header: json, body: `"` + strings.Repeat("a", maxSecretBody) + `"`},
	}
	t.Run("csr patch with two types", func(t *testing.T) {
		r := httptest.NewRequest("PATCH", "https://127.0.0.1:1/apis/certificates.k8s.io/v1/certificatesigningrequests/a", strings.NewReader(`{}`))
		r.Header.Add("Content-Type", "application/merge-patch+json")
		r.Header.Add("Content-Type", "application/apply-patch+yaml")
		require.Error(t, check(r))
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://127.0.0.1:1"+tc.path, strings.NewReader(tc.body))
			for k, v := range tc.header {
				r.Header.Set(k, v)
			}
			require.Error(t, check(r))
		})
	}
}

func TestInjectorAllowsRequests(t *testing.T) {
	cases := []struct{ method, path, contentType, body string }{
		{"GET", "/", "", ""},
		{"GET", "/version", "", ""},
		{"GET", "/apis/apps/v1/namespaces/a/deployments/", "", ""},
		{"GET", "/api/v1/namespaces/a/secrets/b", "", ""},
		{"DELETE", "/api/v1/namespaces/a/secrets/b", "", ""},
		{"GET", "/api/v1/namespaces/a/serviceaccounts/b", "", ""},
		{"POST", "/api/v1/namespaces/a/pods/b/exec", "", ""},
		{"PATCH", "/apis/certificates.k8s.io/v1/certificatesigningrequests/a/approval", "application/merge-patch+json", `{}`},
		{"POST", "/api/v1/namespaces/a/secrets", "application/json; charset=utf-8", `{"type":"Opaque","data":{}}`},
		{"POST", "/api/v1/namespaces/a/secrets", protobufType, protoSecret("Opaque", "")},
		{"PUT", "/api/v1/namespaces/a/secrets/b", protobufType, protoSecret("kubernetes.io/tls", "a.example/b")},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, "https://127.0.0.1:1"+tc.path, strings.NewReader(tc.body))
		if tc.contentType != "" {
			r.Header.Set("Content-Type", tc.contentType)
		}
		require.NoError(t, check(r), "%s %s", tc.method, tc.path)
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.Equal(t, tc.body, string(body))
	}
}

func TestInjectorForwardsBodiesAndUpgrades(t *testing.T) {
	api := newApiServer(t)
	der, key := testSessionCert(t)

	client := clientFor(startInjector(t, api, der, key, nil), clientTls(t, der, key))
	res, err := client.Post("https://127.0.0.1:1/api/v1/namespaces/a/secrets", "application/json", strings.NewReader(`{"type":"Opaque"}`))
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	require.NoError(t, res.Body.Close())
	_, bodies := api.seen()
	assert.Equal(t, []string{`{"type":"Opaque"}`}, bodies)

	conn := tls.Client(startInjector(t, api, der, key, nil), clientTls(t, der, key))
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = io.WriteString(conn, "GET /api/v1/namespaces/a/pods/b/exec HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	up, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer up.Body.Close()
	require.Equal(t, http.StatusSwitchingProtocols, up.StatusCode)
	_, err = io.WriteString(conn, "hello\n")
	require.NoError(t, err)
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "echo hello\n", line)
}

func TestNewInjectorRefusesIncompleteSettings(t *testing.T) {
	api := newApiServer(t)
	der, key := testSessionCert(t)
	good := injectedConfig{
		Config:      Config{Address: "a:1", ServerName: "b", CAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})},
		Certificate: der, PrivateKey: key, Token: "t", Expiration: time.Now().Add(time.Hour),
		Dial:      func(context.Context) (net.Conn, error) { return nil, io.EOF },
		SessionId: "s_complete", ConnectionId: "sc_1",
		Audit: func(context.Context, auditRecord) error { return nil },
	}
	_, err := newInjector(good)
	require.NoError(t, err)
	for name, change := range map[string]func(*injectedConfig){
		"no ca":         func(c *injectedConfig) { c.CAPEM = nil },
		"no name":       func(c *injectedConfig) { c.ServerName = "" },
		"no cert":       func(c *injectedConfig) { c.Certificate = nil },
		"no key":        func(c *injectedConfig) { c.PrivateKey = nil },
		"no token":      func(c *injectedConfig) { c.Token = "" },
		"token newline": func(c *injectedConfig) { c.Token = "a\nb" },
		"expired":       func(c *injectedConfig) { c.Expiration = time.Now() },
		"no dialer":     func(c *injectedConfig) { c.Dial = nil },
		"no session":    func(c *injectedConfig) { c.SessionId = "" },
		"no connection": func(c *injectedConfig) { c.ConnectionId = "" },
		"no audit":      func(c *injectedConfig) { c.Audit = nil },
	} {
		cfg := good
		change(&cfg)
		_, err := newInjector(cfg)
		assert.Error(t, err, name)
	}
}
