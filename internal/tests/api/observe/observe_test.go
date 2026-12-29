// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package observe_test connects observers to the proxy listener of a real
// worker: the TLS handshake, the endpoint and what it refuses.
package observe_test

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	targetspb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/hashicorp/go-hclog"
	"github.com/mr-tron/base58"
	apisessions "github.com/paktek123/hadd/api/sessions"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/commands/sessionscmd"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
)

const token = "observer-token"

func TestObserverListener(t *testing.T) {
	logger := hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error})
	conf, err := config.DevController()
	require.NoError(t, err)
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		WorkerRPCGracePeriod:   helper.DefaultControllerRPCGracePeriod,
	})
	helper.ExpectWorkers(t, c1)
	// Observing is audited, and is refused without audit events.
	workerConf, err := config.DevWorker()
	require.NoError(t, err)
	workerConf.Worker.Name = "w1"
	eventsDir := t.TempDir()
	workerConf.Eventing = &event.EventerConfig{
		AuditEnabled:        true,
		ErrorEventsDisabled: true,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: eventsDir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	}
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Config:           workerConf,
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, c1, w1)

	client := c1.Client()
	client.SetToken(c1.Token().Token)
	tcl := targets.NewClient(client)
	authorized, err := tcl.AuthorizeSession(c1.Context(), "ttcp_1234567890", targets.WithHostId("hst_1234567890"))
	require.NoError(t, err)
	authz, err := authorized.GetSessionAuthorization()
	require.NoError(t, err)
	marshaled, err := base58.FastBase58Decoding(authz.AuthorizationToken)
	require.NoError(t, err)
	data := &targetspb.SessionAuthorizationData{}
	require.NoError(t, proto.Unmarshal(marshaled, data))
	sid := authz.SessionId
	cert, err := x509.ParseCertificate(data.Certificate)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	addr := w1.ProxyAddrs()[0]

	// What an observer has: the session certificate to pin, and nothing else.
	observerTLS := func() *tls.Config {
		return &tls.Config{RootCAs: roots, ServerName: sid, NextProtos: []string{observe.ALPN, "http/1.1"}, MinVersion: tls.VersionTLS13}
	}
	// dial returns the status of the answer, or 0 when there was none.
	dial := func(path string, conf *tls.Config) (*websocket.Conn, int, error) {
		// The handshake is done here: a websocket request through
		// http.Transport drops the protocol names of TLSClientConfig.
		transport := &http.Transport{DialTLSContext: (&tls.Dialer{Config: conf}).DialContext, DisableKeepAlives: true}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		t.Cleanup(cancel)
		conn, resp, err := websocket.Dial(ctx, "wss://"+addr+path, &websocket.DialOptions{
			HTTPClient:   &http.Client{Transport: transport},
			Subprotocols: []string{observe.ALPN},
		})
		status := 0
		if resp != nil {
			status = resp.StatusCode
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
		}
		return conn, status, err
	}

	// Nothing is served for a session the worker has no connection of.
	_, _, err = dial(observe.Path, observerTLS())
	require.Error(t, err)

	broadcaster, release := w1.Observers().Join(sid)
	defer release()
	refusedToken := func(presented string) string {
		c, _, err := dial(observe.Path, observerTLS())
		require.NoError(t, err)
		require.NoError(t, c.Write(t.Context(), websocket.MessageText, []byte(presented)))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, p, err := c.Read(ctx)
		assert.Empty(t, p)
		var ce websocket.CloseError
		require.ErrorAs(t, err, &ce)
		return ce.Reason
	}
	// The worker asks the controller, which knows no such token.
	assert.Equal(t, string(observation.ReasonNotGranted), refusedToken("guess"))

	// The controller issues none either: a tcp session is not recorded.
	req, err := client.NewRequest(c1.Context(), "POST", "sessions/"+sid+":observe", map[string]any{})
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	res := resp.HttpResponse()
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)

	until := time.Now().Add(time.Hour)
	w1.SetObserveConfirmer(func(_ context.Context, presented string, _ bool) (observe.Authorization, error) {
		switch presented {
		case token:
			return observe.Authorization{SessionId: sid, UserId: "u_1234567890", Role: observation.Observer, Expiry: until}, nil
		case "other-session":
			return observe.Authorization{SessionId: "s_0000000000", UserId: "u_1234567890", Role: observation.Observer, Expiry: until}, nil
		}
		return observe.Authorization{}, fmt.Errorf("%w: unknown token", observation.ErrRefused)
	})
	read := func(c *websocket.Conn) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, p, err := c.Read(ctx)
		return p, err
	}
	closeReason := func(err error) string {
		var ce websocket.CloseError
		if errors.As(err, &ce) {
			return ce.Reason
		}
		return ""
	}
	attach := func(presented string) *websocket.Conn {
		t.Helper()
		c, _, err := dial(observe.Path, observerTLS())
		require.NoError(t, err)
		require.NoError(t, c.Write(t.Context(), websocket.MessageText, []byte(presented)))
		return c
	}

	for name, presented := range map[string]string{
		"unknown token":              "guess",
		"a token of another session": "other-session",
	} {
		c := attach(presented)
		p, err := read(c)
		assert.Empty(t, p, name)
		assert.Equal(t, string(observation.ReasonNotGranted), closeReason(err), name)
	}

	// The same handshake does not reach the session itself.
	_, status, err := dial("/v1/proxy", observerTLS())
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, status)

	// Nor can it be used without offering the observer protocol.
	plain := observerTLS()
	plain.NextProtos = []string{"http/1.1", sid}
	_, _, err = dial(observe.Path, plain)
	require.Error(t, err)

	// The user of the session, who has its key, is not an observer.
	user := observerTLS()
	user.NextProtos = []string{"http/1.1", sid}
	user.Certificates = []tls.Certificate{{Certificate: [][]byte{data.Certificate}, PrivateKey: ed25519.PrivateKey(data.PrivateKey)}}
	_, status, err = dial(observe.Path, user)
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, status)

	watching := attach(token)
	chatty := attach(token)
	// Output written before the observers have subscribed is not theirs, so it
	// is repeated until each has some.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			_, _ = broadcaster.Write([]byte("output"))
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	for _, c := range []*websocket.Conn{watching, chatty} {
		p, err := read(c)
		require.NoError(t, err)
		assert.Equal(t, "output", string(p))
	}

	// An observer can not send input: trying ends the observation.
	require.NoError(t, chatty.Write(t.Context(), websocket.MessageText, []byte("ls\n")))
	for err = nil; err == nil; _, err = read(chatty) {
	}
	assert.Equal(t, websocket.StatusPolicyViolation, websocket.CloseStatus(err))

	// What `hadd sessions watch` does with a ticket.
	_, releaseMore := w1.Observers().Join(sid)
	ticket := &apisessions.ObservationTicket{
		SessionId:        sid,
		ObservationToken: token,
		Certificate:      data.Certificate,
		// The first address answers nothing.
		WorkerAddresses: []string{"127.0.0.1:1", addr},
	}
	shown := &signalWriter{first: make(chan struct{})}
	watched := make(chan observation.Reason, 1)
	go func() {
		reason, err := sessionscmd.Watch(t.Context(), ticket, shown)
		assert.NoError(t, err)
		watched <- reason
	}()
	select {
	case <-shown.first:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was shown")
	}

	release()
	releaseMore()
	select {
	case reason := <-watched:
		assert.Equal(t, observation.ReasonSessionEnded, reason)
	case <-time.After(10 * time.Second):
		t.Fatal("watching did not stop")
	}
	assert.Contains(t, shown.text.String(), "output")
	for err = nil; err == nil; _, err = read(watching) {
	}
	assert.Equal(t, string(observation.ReasonSessionEnded), closeReason(err))

	// Guessing is limited, so that it costs neither sockets nor controller
	// calls.
	_, release = w1.Observers().Join(sid)
	defer release()
	var limited bool
	for range 20 {
		c, status, err := dial(observe.Path, observerTLS())
		if err != nil {
			assert.Equal(t, http.StatusTooManyRequests, status)
			limited = true
			break
		}
		require.NoError(t, c.Write(t.Context(), websocket.MessageText, []byte("guess")))
		_, _ = read(c)
	}
	assert.True(t, limited)

	events, err := os.ReadFile(filepath.Join(eventsDir, "events.log"))
	require.NoError(t, err)
	for _, want := range []string{"observer_attached", "observer_detached", "connection_refused", sid} {
		assert.Contains(t, string(events), want)
	}
	assert.NotContains(t, string(events), token)
}

// signalWriter collects what is written and says when the first write came.
type signalWriter struct {
	text  strings.Builder
	once  sync.Once
	first chan struct{}
}

func (w *signalWriter) Write(p []byte) (int, error) {
	n, err := w.text.Write(p)
	w.once.Do(func() { close(w.first) })
	return n, err
}
