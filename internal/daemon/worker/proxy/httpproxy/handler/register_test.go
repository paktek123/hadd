// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func auditContext(t *testing.T, enabled bool) (context.Context, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "events")
	e, err := event.NewEventer(hclog.NewNullLogger(), new(sync.Mutex), "test", event.EventerConfig{
		AuditEnabled: enabled,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: dir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	})
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	return ctx, filepath.Join(dir, "events.log")
}

// workerConn is a client connection as the worker hands it to a handler: a
// net.Conn over a websocket. The first result is the client's end.
func workerConn(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	conns := make(chan net.Conn, 1)
	done := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conns <- websocket.NetConn(context.Background(), c, websocket.MessageBinary)
		<-done
	}))
	t.Cleanup(s.Close)
	t.Cleanup(func() { close(done) })
	c, resp, err := websocket.Dial(context.Background(), s.URL, nil)
	require.NoError(t, err)
	if resp.Body != nil {
		require.NoError(t, resp.Body.Close())
	}
	client := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	t.Cleanup(func() { _ = client.Close() })
	return client, <-conns
}

func sessionInput(t *testing.T, address string) *anypb.Any {
	t.Helper()
	pb, err := anypb.New(&services.HttpSessionInput{
		SessionId: "s_1", ConnectionId: "sc_1", TargetId: "thttp_1",
		UpstreamScheme: "http", UpstreamAddress: address,
		Expiration: timestamppb.New(time.Now().Add(time.Minute)),
	})
	require.NoError(t, err)
	return pb
}

func proxyDialer(t *testing.T, address string, dials *int) *proxy.ProxyDialer {
	t.Helper()
	pd, err := proxy.NewProxyDialer(context.Background(), func(...proxy.Option) (net.Conn, error) {
		*dials++
		return net.Dial("tcp", address)
	})
	require.NoError(t, err)
	return pd
}

// Requests that follow one another on a connection are all served, over the
// kind of conn the worker uses, and each is an audit event.
func TestHandleProxy(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello "+r.URL.Path)
	}))
	defer app.Close()
	address := app.Listener.Addr().String()
	ctx, file := auditContext(t, true)
	client, server := workerConn(t)

	var dials int
	run, err := handleProxy(ctx, ctx, nil, server, proxyDialer(t, address, &dials), "sc_1", sessionInput(t, address), nil)
	require.NoError(t, err)
	assert.Equal(t, 1, dials)
	served := make(chan struct{})
	go func() { defer close(served); run() }()

	br := bufio.NewReader(client)
	for _, path := range []string{"/one", "/two", "/three"} {
		_, err := io.WriteString(client, "GET "+path+" HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, "hello "+path, string(body))
		// Past the moment the server starts to wait for the next request.
		time.Sleep(50 * time.Millisecond)
	}
	require.NoError(t, client.Close())
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not return")
	}

	got, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, 3, strings.Count(string(got), `"operation":"http-request"`))
}

func TestHandleProxyRefuses(t *testing.T) {
	ctx, _ := auditContext(t, true)
	noAudit, _ := auditContext(t, false)
	const address = "127.0.0.1:1"
	ruleSets := proxy.WithSessionRuleSets(&services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{}}})
	for name, tc := range map[string]struct {
		ctx    context.Context
		connId string
		input  *anypb.Any
		opts   []proxy.Option
	}{
		"audit events disabled": {noAudit, "sc_1", sessionInput(t, address), nil},
		"another connection":    {ctx, "sc_2", sessionInput(t, address), nil},
		"no connection id":      {ctx, "", sessionInput(t, address), nil},
		"no input":              {ctx, "sc_1", nil, nil},
		"rule sets":             {ctx, "sc_1", sessionInput(t, address), []proxy.Option{ruleSets}},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			var dials int
			run, err := handleProxy(tc.ctx, tc.ctx, nil, server, proxyDialer(t, address, &dials), tc.connId, tc.input, nil, tc.opts...)
			require.Error(t, err)
			assert.Nil(t, run)
			// Refused before the application is reached.
			assert.Zero(t, dials)
		})
	}
}
