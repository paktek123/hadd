// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"bufio"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/requestaudit"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/upstream"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type audit struct {
	mu   sync.Mutex
	recs []requestaudit.Record
	err  error
}

func (a *audit) write(_ context.Context, r requestaudit.Record) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.recs = append(a.recs, r)
	return a.err
}

type session struct {
	client net.Conn
	br     *bufio.Reader
	cancel context.CancelFunc
	served chan error
}

// start serves one connection to app. change may alter the configuration.
func start(t *testing.T, app *httptest.Server, a *audit, change func(*Config)) *session {
	t.Helper()
	cfg := Config{
		SessionId: "s_1", ConnectionId: "sc_1", TargetId: "thttp_1",
		Expiration: time.Now().Add(time.Minute),
		Upstream: upstream.Config{
			// example.com is a name in the test server certificate.
			Address: app.Listener.Addr().String(), ServerName: "example.com",
			CA:          pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: app.Certificate().Raw}),
			Credential:  &upstream.Credential{Token: "test-token"},
			DialContext: (&net.Dialer{}).DialContext,
		},
		Audit: a.write,
	}
	if change != nil {
		change(&cfg)
	}
	p, err := New(cfg)
	require.NoError(t, err)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	server, err := l.Accept()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{client: client, br: bufio.NewReader(client), cancel: cancel, served: make(chan error, 1)}
	go func() { s.served <- p.Serve(ctx, server) }()
	t.Cleanup(func() { cancel(); _ = client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
	return s
}

// answer is what the client got.
type answer struct {
	StatusCode int
	Header     http.Header
}

// read reads one response, its body included.
func (s *session) read(t *testing.T) (answer, string) {
	t.Helper()
	resp, err := http.ReadResponse(s.br, nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return answer{resp.StatusCode, resp.Header}, string(body)
}

func (s *session) do(t *testing.T, raw string) (answer, string) {
	t.Helper()
	_, err := io.WriteString(s.client, raw)
	require.NoError(t, err)
	return s.read(t)
}

func (s *session) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.served:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
		return nil
	}
}

func application(t *testing.T) *httptest.Server {
	t.Helper()
	app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			conn, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = brw.Flush()
			_, _ = io.Copy(conn, brw)
			return
		}
		w.Header().Set("Set-Cookie", "sid=1; Domain=example.com")
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s|%s|%s|%s", r.Host, r.Header.Get("Authorization"), r.Header.Get("Cookie"), b)
	}))
	t.Cleanup(app.Close)
	return app
}

func TestServe(t *testing.T) {
	a := &audit{}
	s := start(t, application(t), a, nil)

	resp, body := s.do(t, "POST /login/test-secret?x=1 HTTP/1.1\r\nHost: localhost:1\r\nAuthorization: client\r\nCookie: other=1\r\nContent-Length: 4\r\n\r\nping")
	assert.Equal(t, 200, resp.StatusCode)
	_, port, _ := strings.Cut(body, "|")
	assert.Equal(t, "Bearer test-token||ping", port)
	cookie := resp.Header.Get("Set-Cookie")
	assert.True(t, strings.HasPrefix(cookie, "hadd_") && strings.HasSuffix(cookie, "sid=1"), cookie)

	// The same connection: the cookie goes back, a forged request does not.
	name, _, _ := strings.Cut(cookie, ";")
	_, body = s.do(t, "GET / HTTP/1.1\r\nHost: localhost:1\r\nCookie: "+name+"\r\n\r\n")
	assert.Contains(t, body, "|sid=1|")
	resp, _ = s.do(t, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	assert.Equal(t, 403, resp.StatusCode)
	resp, _ = s.do(t, "GET / HTTP/1.1\r\nHost: localhost:1\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
	assert.Equal(t, 400, resp.StatusCode)

	require.NoError(t, s.client.Close())
	require.NoError(t, s.wait(t))
	require.Len(t, a.recs, 4)
	assert.Equal(t, "/login", a.recs[0].PathPrefix)
	assert.Equal(t, int64(4), a.recs[0].RequestBytes)
	assert.Positive(t, a.recs[0].ResponseBytes)
	assert.Equal(t, []int{200, 200, 403, 400}, []int{a.recs[0].Status, a.recs[1].Status, a.recs[2].Status, a.recs[3].Status})
}

func TestWebsocketIsClosedWithTheSession(t *testing.T) {
	for name, end := range map[string]func(*session){
		"cancel":       func(s *session) { s.cancel() },
		"client close": func(s *session) { _ = s.client.Close() },
		"expiry":       func(*session) {},
	} {
		t.Run(name, func(t *testing.T) {
			a := &audit{}
			s := start(t, application(t), a, func(c *Config) {
				if name == "expiry" {
					c.Expiration = time.Now().Add(2 * time.Second)
				}
			})
			_, err := io.WriteString(s.client, "GET /ws HTTP/1.1\r\nHost: localhost:1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			require.NoError(t, err)
			resp, _ := s.read(t)
			require.Equal(t, 101, resp.StatusCode)
			_, err = io.WriteString(s.client, "hello")
			require.NoError(t, err)
			got := make([]byte, 5)
			_, err = io.ReadFull(s.br, got)
			require.NoError(t, err)
			end(s)
			require.NoError(t, s.wait(t))
			require.Len(t, a.recs, 1)
			assert.Equal(t, 101, a.recs[0].Status)
			assert.Equal(t, int64(5), a.recs[0].RequestBytes)
		})
	}
}

func TestAuditFailureClosesTheConnection(t *testing.T) {
	a := &audit{err: errors.New("sink is down")}
	s := start(t, application(t), a, nil)
	_, err := io.WriteString(s.client, "GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
	require.NoError(t, err)
	assert.ErrorIs(t, s.wait(t), ErrAudit)
	assert.Len(t, a.recs, 1)
}

// seen is what reached the application.
type seen struct {
	method  string
	origin  []string
	trailer http.Header
}

func recording(t *testing.T, status int) (*httptest.Server, chan seen) {
	t.Helper()
	got := make(chan seen, 8)
	app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got <- seen{r.Method, r.Header.Values("Origin"), r.Trailer}
		if r.Header.Get("Upgrade") == "" {
			w.WriteHeader(status)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
	}))
	t.Cleanup(app.Close)
	return app, got
}

func TestOrigin(t *testing.T) {
	const upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	for name, extra := range map[string]string{"request": "", "websocket": upgrade} {
		t.Run(name, func(t *testing.T) {
			app, got := recording(t, http.StatusOK)
			_, port, err := net.SplitHostPort(app.Listener.Addr().String())
			require.NoError(t, err)
			send := func(origin string) int {
				s := start(t, app, &audit{}, nil)
				resp, _ := s.do(t, "GET / HTTP/1.1\r\nHost: localhost:1\r\n"+extra+origin+"\r\n")
				return resp.StatusCode
			}

			// A foreign origin, the application's own included, is refused and
			// nothing reaches the application.
			for _, foreign := range []string{"http://evil.example", "http://localhost:2", "https://example.com:" + port, "null"} {
				assert.Equal(t, 403, send("Origin: "+foreign+"\r\n"), foreign)
			}
			assert.Empty(t, got)

			send("Origin: http://localhost:1\r\n")
			assert.Equal(t, []string{"https://example.com:" + port}, (<-got).origin)
			send("")
			assert.Empty(t, (<-got).origin)
		})
	}
}

func TestOriginLeavesOutTheDefaultPort(t *testing.T) {
	assert.Equal(t, "https://app.test", origin("https", "App.test", "443"))
	assert.Equal(t, "http://app.test", origin("http", "app.test", "80"))
	assert.Equal(t, "https://app.test:80", origin("https", "app.test", "80"))
	assert.Equal(t, "https://[::1]", origin("https", "::1", "443"))
	assert.Equal(t, "https://[::1]:8443", origin("https", "::1", "8443"))
}

func TestTraceIsNotForwarded(t *testing.T) {
	app, got := recording(t, http.StatusOK)
	a := &audit{}
	s := start(t, app, a, nil)
	for _, method := range []string{"TRACE", "TRACK"} {
		resp, body := s.do(t, method+" / HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
		assert.Equal(t, 403, resp.StatusCode)
		assert.NotContains(t, body, "test-token")
	}
	require.NoError(t, s.client.Close())
	require.NoError(t, s.wait(t))
	assert.Empty(t, got)
	require.Len(t, a.recs, 2)
	assert.Equal(t, 403, a.recs[0].Status)
}

func TestTrailersAreNotForwarded(t *testing.T) {
	app, got := recording(t, http.StatusOK)
	s := start(t, app, &audit{}, nil)
	for _, declare := range []string{"Trailer: Authorization, Cookie\r\n", ""} {
		resp, _ := s.do(t, "POST / HTTP/1.1\r\nHost: localhost:1\r\nTransfer-Encoding: chunked\r\n"+declare+
			"\r\n4\r\nping\r\n0\r\nAuthorization: client\r\nCookie: a=1\r\n\r\n")
		assert.Equal(t, 200, resp.StatusCode)
		assert.Empty(t, (<-got).trailer)
	}
}

func TestStatusThatCanNotBeAudited(t *testing.T) {
	app, _ := recording(t, 799)
	a := &audit{}
	s := start(t, app, a, nil)
	resp, _ := s.do(t, "GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
	assert.Equal(t, 502, resp.StatusCode)
	require.NoError(t, s.client.Close())
	require.NoError(t, s.wait(t))
	require.Len(t, a.recs, 1)
	assert.Equal(t, 502, a.recs[0].Status)
}

func TestUnreachableApplication(t *testing.T) {
	a := &audit{}
	s := start(t, application(t), a, func(c *Config) { c.Upstream.ServerName = "other.test" })
	resp, body := s.do(t, "GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
	assert.Equal(t, 502, resp.StatusCode)
	assert.Empty(t, body)
}

func TestNewRefuses(t *testing.T) {
	ok := Config{
		SessionId: "s", ConnectionId: "c", TargetId: "t", Expiration: time.Now().Add(time.Minute),
		Upstream: upstream.Config{Address: "a.test:443", DialContext: (&net.Dialer{}).DialContext},
		Audit:    (&audit{}).write,
	}
	_, err := New(ok)
	require.NoError(t, err)
	for _, change := range []func(*Config){
		func(c *Config) { c.SessionId = "" },
		func(c *Config) { c.TargetId = "" },
		func(c *Config) { c.Audit = nil },
		func(c *Config) { c.Expiration = time.Now() },
		func(c *Config) { c.Upstream.DialContext = nil },
	} {
		cfg := ok
		change(&cfg)
		_, err := New(cfg)
		assert.Error(t, err)
	}
}

func TestDecodeSessionInput(t *testing.T) {
	ok := func() *services.HttpSessionInput {
		return &services.HttpSessionInput{
			SessionId: "s", ConnectionId: "c", TargetId: "t",
			UpstreamAddress: "a.test:443", UpstreamScheme: "https",
			Expiration:         timestamppb.New(time.Now().Add(time.Minute)),
			InjectedCredential: []byte("sealed"),
		}
	}
	decrypt := func(_ context.Context, _ []byte, to proto.Message) error {
		to.(*services.HttpInjectedCredential).Token = "test-token"
		return nil
	}
	decode := func(in proto.Message, df func(context.Context, []byte, proto.Message) error) (Config, error) {
		pb, err := anypb.New(in)
		require.NoError(t, err)
		return DecodeSessionInput(context.Background(), df, pb)
	}
	cfg, err := decode(ok(), decrypt)
	require.NoError(t, err)
	assert.Equal(t, "test-token", cfg.Upstream.Credential.Token)

	for name, change := range map[string]func(*services.HttpSessionInput){
		"session":    func(in *services.HttpSessionInput) { in.SessionId = "" },
		"target":     func(in *services.HttpSessionInput) { in.TargetId = "" },
		"address":    func(in *services.HttpSessionInput) { in.UpstreamAddress = "a.test" },
		"scheme":     func(in *services.HttpSessionInput) { in.UpstreamScheme = "" },
		"expiration": func(in *services.HttpSessionInput) { in.Expiration = nil },
	} {
		in := ok()
		change(in)
		_, err := decode(in, decrypt)
		assert.Error(t, err, name)
	}
	_, err = decode(ok(), nil)
	assert.Error(t, err)
	_, err = decode(ok(), func(context.Context, []byte, proto.Message) error { return errors.New("test-token") })
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "test-token")
	_, err = decode(&services.HttpInjectedCredential{}, decrypt)
	assert.Error(t, err)
	_, err = DecodeSessionInput(context.Background(), decrypt, nil)
	assert.Error(t, err)
}
