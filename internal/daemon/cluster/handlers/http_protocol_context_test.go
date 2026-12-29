// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bufio"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	_ "github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/handler"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/selection"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
)

const (
	httpUser       = "http-user"
	httpPassword   = "canary-http-password"
	httpSessionId  = "s_1234567890"
	httpConnection = "sc_1234567890"
)

func httpStoredCredential(t *testing.T, c *pbs.Credential) session.Credential {
	t.Helper()
	b, err := proto.Marshal(c)
	require.NoError(t, err)
	return b
}

func httpPasswordCredential(t *testing.T) session.Credential {
	t.Helper()
	return httpStoredCredential(t, &pbs.Credential{Credential: &pbs.Credential_UsernamePassword{
		UsernamePassword: &pbs.UsernamePassword{Username: httpUser, Password: httpPassword},
	}})
}

func httpSession(address string) *session.Session {
	return &session.Session{
		PublicId:       httpSessionId,
		TargetId:       "thttp_1234567890",
		Endpoint:       "http://" + address,
		ExpirationTime: &timestamp.Timestamp{Timestamp: timestamppb.New(time.Now().Add(time.Hour))},
		HttpUpstream:   session.HttpUpstream{Scheme: "https"},
	}
}

// httpUpstream is a session of an application reached with the given settings.
func httpUpstreamSession(up session.HttpUpstream) *session.Session {
	sess := httpSession("app.internal:8443")
	sess.HttpUpstream = up
	return sess
}

// httpSource holds the credentials stored for a session.
func httpSource(t *testing.T, creds ...session.Credential) httpContext {
	t.Helper()
	return httpContext{
		credentials: func(context.Context, string) ([]session.Credential, error) {
			// The hook clears what it is given.
			var out []session.Credential
			for _, c := range creds {
				out = append(out, append(session.Credential(nil), c...))
			}
			return out, nil
		},
		encrypt: func(context.Context, string, *pbs.HttpInjectedCredential) ([]byte, error) {
			return []byte("sealed"), nil
		},
	}
}

func httpInput(t *testing.T, sess *session.Session, src httpContext, workerId string) (*anypb.Any, error) {
	t.Helper()
	req := &pbs.AuthorizeConnectionRequest{SessionId: httpSessionId, WorkerId: workerId}
	return newHttpProtocolContext(sess, src)(context.Background(), nil, nil, nil, req, nil, httpConnection, nil)
}

func TestHttpProtocolContext(t *testing.T) {
	sess := httpSession("app.internal:8443")
	decode := func(pc *anypb.Any) *pbs.HttpSessionInput {
		in := &pbs.HttpSessionInput{}
		require.NoError(t, pc.UnmarshalTo(in))
		return in
	}

	pc, err := httpInput(t, sess, httpSource(t, httpPasswordCredential(t)), "w_1")
	require.NoError(t, err)
	in := decode(pc)
	assert.Equal(t, "app.internal:8443", in.GetUpstreamAddress())
	assert.Equal(t, "https", in.GetUpstreamScheme())
	assert.Equal(t, httpConnection, in.GetConnectionId())
	assert.Equal(t, []byte("sealed"), in.GetInjectedCredential())

	// A bearer token is injected like a password.
	bearer := httpStoredCredential(t, &pbs.Credential{Credential: &pbs.Credential_BearerToken{
		BearerToken: &pbs.BearerToken{Token: "canary-token"},
	}})
	src := httpSource(t, bearer)
	var injected string
	src.encrypt = func(_ context.Context, _ string, c *pbs.HttpInjectedCredential) ([]byte, error) {
		injected = c.GetToken()
		assert.Empty(t, c.GetPassword())
		return []byte("sealed"), nil
	}
	pc, err = httpInput(t, sess, src, "w_1")
	require.NoError(t, err)
	assert.Equal(t, "canary-token", injected)
	assert.Equal(t, []byte("sealed"), decode(pc).GetInjectedCredential())
	_, err = httpInput(t, httpUpstreamSession(session.HttpUpstream{Scheme: "http"}), httpSource(t, bearer), "w_1")
	require.Error(t, err, "a token is never sent over plain http")

	// Without a credential source none is sent, also over plain http.
	plainHttp := session.HttpUpstream{Scheme: "http"}
	pc, err = httpInput(t, httpUpstreamSession(plainHttp), httpSource(t), "w_1")
	require.NoError(t, err)
	assert.Empty(t, decode(pc).GetInjectedCredential())

	password := httpPasswordCredential(t)
	keyCredential := httpStoredCredential(t, &pbs.Credential{Credential: &pbs.Credential_SshPrivateKey{
		SshPrivateKey: &pbs.SshPrivateKey{Username: httpUser, PrivateKey: "key"},
	}})
	failing := errors.New("boom")

	noCredentials := httpSource(t)
	noCredentials.credentials = func(context.Context, string) ([]session.Credential, error) { return nil, failing }
	noEncryption := httpSource(t, password)
	noEncryption.encrypt = func(context.Context, string, *pbs.HttpInjectedCredential) ([]byte, error) { return nil, failing }
	clearText := httpSource(t, password)
	clearText.encrypt = func(_ context.Context, _ string, c *pbs.HttpInjectedCredential) ([]byte, error) {
		return proto.Marshal(c)
	}

	tcpSession := httpSession("app.internal:8443")
	tcpSession.Endpoint = "tcp://app.internal:8443"
	otherSession := httpSession("app.internal:8443")
	otherSession.PublicId = "s_other"

	for name, tc := range map[string]struct {
		sess   *session.Session
		src    httpContext
		worker string
	}{
		"no session":             {nil, httpSource(t), "w_1"},
		"another session":        {otherSession, httpSource(t), "w_1"},
		"not an http endpoint":   {tcpSession, httpSource(t), "w_1"},
		"no upstream settings":   {httpUpstreamSession(session.HttpUpstream{}), httpSource(t), "w_1"},
		"bad CA certificate":     {httpUpstreamSession(session.HttpUpstream{Scheme: "https", CaCertificate: "not a certificate"}), httpSource(t), "w_1"},
		"bad server name":        {httpUpstreamSession(session.HttpUpstream{Scheme: "https", TlsServerName: "not a name"}), httpSource(t), "w_1"},
		"credentials unreadable": {sess, noCredentials, "w_1"},
		"credential missing":     {httpUpstreamSession(session.HttpUpstream{Scheme: "https", InjectsCredential: true}), httpSource(t), "w_1"},
		"two credentials":        {sess, httpSource(t, password, password), "w_1"},
		"password over http":     {httpUpstreamSession(plainHttp), httpSource(t, password), "w_1"},
		"no worker":              {sess, httpSource(t, password), ""},
		"kind not injectable":    {sess, httpSource(t, keyCredential), "w_1"},
		"encryption failed":      {sess, noEncryption, "w_1"},
		"not encrypted":          {sess, clearText, "w_1"},
	} {
		t.Run(name, func(t *testing.T) {
			pc, err := httpInput(t, tc.sess, tc.src, tc.worker)
			require.Error(t, err)
			assert.Nil(t, pc)
			assert.NotContains(t, err.Error(), httpPassword)
		})
	}
}

func TestWorkerGetsNoPlainCredentials(t *testing.T) {
	assert.True(t, workerGetsNoPlainCredentials("thttp_1234567890"))
	assert.True(t, workerGetsNoPlainCredentials("tssh_1234567890"))
	assert.True(t, workerGetsNoPlainCredentials("tpg_1234567890"))
	assert.True(t, workerGetsNoPlainCredentials("tmy_1234567890"))
	assert.True(t, workerGetsNoPlainCredentials("trdp_1234567890"))
	assert.False(t, workerGetsNoPlainCredentials("ttcp_1234567890"))
}

func httpAuditContext(t *testing.T) context.Context {
	t.Helper()
	e, err := event.NewEventer(hclog.NewNullLogger(), new(sync.Mutex), "test", event.EventerConfig{
		AuditEnabled: true,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: filepath.Join(t.TempDir(), "events"), FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	})
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	return ctx
}

// TestHttpSessionEndToEnd runs a stored credential through the controller's
// http session input, the worker's choice of handler and the handler itself to
// an application, with the real node encryption.
func TestHttpSessionEndToEnd(t *testing.T) {
	ctx := httpAuditContext(t)
	storage, creds, keyId := e2eWorker(t, ctx)
	_, otherCreds, _ := e2eWorker(t, ctx)
	decrypt := func(c *types.NodeCredentials) proxy.DecryptFn {
		return func(ctx context.Context, from []byte, to proto.Message) error {
			return nodeenrollment.DecryptMessage(ctx, from, c, to)
		}
	}

	var (
		mu    sync.Mutex
		auths []string
	)
	cancelled := make(chan struct{})
	app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		if r.URL.Path != "/stream" {
			_, _ = io.WriteString(w, "hello")
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
	}))
	defer app.Close()
	address := app.Listener.Addr().String()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: app.Certificate().Raw}))

	sess := httpSession(address)
	sess.HttpUpstream.CaCertificate = ca
	src := httpSource(t, httpPasswordCredential(t))
	src.encrypt = func(ctx context.Context, _ string, c *pbs.HttpInjectedCredential) ([]byte, error) {
		info, err := types.LoadNodeInformation(ctx, storage, keyId)
		if err != nil {
			return nil, err
		}
		return nodeenrollment.EncryptMessage(ctx, c, info)
	}
	pc, err := httpInput(t, sess, src, "w_1")
	require.NoError(t, err)
	assert.NotContains(t, string(pc.GetValue()), httpPassword)

	handler, err := selection.Handler(selection.Input{ProtocolContext: pc, Endpoint: sess.Endpoint})
	require.NoError(t, err)
	dialer, err := proxy.NewProxyDialer(ctx, func(...proxy.Option) (net.Conn, error) {
		return net.Dial("tcp", address)
	})
	require.NoError(t, err)

	// A worker the credential was not encrypted for refuses the session.
	_, refused := net.Pipe()
	_, err = handler(ctx, ctx, decrypt(otherCreds), refused, dialer, httpConnection, pc, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), httpPassword)

	client, server := net.Pipe()
	defer client.Close()
	run, err := handler(ctx, ctx, decrypt(creds), server, dialer, httpConnection, pc, nil)
	require.NoError(t, err)
	served := make(chan struct{})
	go func() { defer close(served); run() }()

	br := bufio.NewReader(client)
	_, err = io.WriteString(client, "GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, "hello", string(body))
	for name, values := range resp.Header {
		for _, v := range values {
			assert.NotContains(t, v, httpPassword, name)
			assert.NotContains(t, v, "Basic ", name)
		}
	}

	_, err = io.WriteString(client, "GET /stream HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(br, nil)
	require.NoError(t, err)
	// Closed when the test ends: the body only ends with the session.
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// A cancelled session has its connection closed by the worker, which must
	// end the request the application is still serving.
	require.NoError(t, server.Close())
	for what, done := range map[string]chan struct{}{"application request": cancelled, "handler": served} {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("the %s did not end", what)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, auths, 2)
	req := http.Request{Header: http.Header{"Authorization": {auths[0]}}}
	user, password, ok := req.BasicAuth()
	require.True(t, ok)
	assert.Equal(t, httpUser, user)
	assert.Equal(t, httpPassword, password)
}
