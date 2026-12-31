// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const webUI = "https://hadd.example.com"

type events struct {
	mu   sync.Mutex
	seen []observation.Event
}

func (e *events) record(_ context.Context, ev observation.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen = append(e.seen, ev)
	return nil
}

func webServer(t *testing.T, r *observe.Registry, confirm observe.Confirmer, record observe.Recorder) *httptest.Server {
	t.Helper()
	h, err := observe.WebHandler(r, func() observe.Confirmer { return confirm }, record, []string{webUI + ":443/"}, time.Second, time.Second)
	require.NoError(t, err)
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	return s
}

func dialWeb(t *testing.T, s *httptest.Server, path, origin string) (*websocket.Conn, int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	header := http.Header{}
	if origin != "" {
		header.Set("Origin", origin)
	}
	conn, resp, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(s.URL, "https")+path, &websocket.DialOptions{
		HTTPClient: s.Client(),
		HTTPHeader: header,
	})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		// A refused handshake has a body. An accepted one has none.
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if conn != nil {
		t.Cleanup(func() { _ = conn.CloseNow() })
	}
	return conn, status, err
}

// present sends a token and returns why the worker closed the connection.
func present(t *testing.T, conn *websocket.Conn) observation.Reason {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, conn.Write(ctx, websocket.MessageText, []byte("token")))
	_, p, err := conn.Read(ctx)
	require.Error(t, err, "nothing may be sent, got %q", p)
	var closed websocket.CloseError
	require.ErrorAs(t, err, &closed)
	return observation.Reason(closed.Reason)
}

func TestWebHandler_Settings(t *testing.T) {
	confirmer := func() observe.Confirmer { return granted(time.Hour) }
	for _, origins := range [][]string{
		nil,
		{""},
		{"*"},
		{"http://hadd.example.com"},
		{"https://*.example.com"},
		{"https://hadd.example.com/ui"},
		{"https://user@hadd.example.com"},
		{"hadd.example.com"},
		{webUI, "http://other.example.com"},
	} {
		_, err := observe.WebHandler(&observe.Registry{}, confirmer, noRecord, origins, time.Second, time.Second)
		assert.Error(t, err, origins)
	}
	_, err := observe.WebHandler(&observe.Registry{}, confirmer, nil, []string{webUI}, time.Second, time.Second)
	assert.Error(t, err)
}

func TestWebHandler_Refuses(t *testing.T) {
	var r observe.Registry
	_, release := r.Join(sid)
	defer release()
	s := webServer(t, &r, granted(time.Hour), noRecord)

	for name, tc := range map[string]struct {
		path, origin string
		status       int
	}{
		"no origin":          {observe.WebPath + sid, "", http.StatusForbidden},
		"another origin":     {observe.WebPath + sid, "https://evil.example.com", http.StatusForbidden},
		"a longer host":      {observe.WebPath + sid, webUI + ".evil.example.com", http.StatusForbidden},
		"the worker itself":  {observe.WebPath + sid, s.URL, http.StatusForbidden},
		"null origin":        {observe.WebPath + sid, "null", http.StatusForbidden},
		"another path":       {"/v1/proxy", webUI, http.StatusNotFound},
		"no session":         {observe.WebPath, webUI, http.StatusNotFound},
		"something after":    {observe.WebPath + sid + "/x", webUI, http.StatusNotFound},
		"session not served": {observe.WebPath + "s_other", webUI, http.StatusNotFound},
	} {
		_, status, err := dialWeb(t, s, tc.path, tc.origin)
		assert.Error(t, err, name)
		assert.Equal(t, tc.status, status, name)
	}
}

// A moderator token never attaches, so a browser never counts as a moderator.
func TestWebHandler_RefusesModerator(t *testing.T) {
	var r observe.Registry
	_, release := r.Join(sid)
	defer release()
	var mu sync.Mutex
	var attachedCalls int
	moderator := func(_ context.Context, _ string, attached bool) (observe.Authorization, error) {
		mu.Lock()
		defer mu.Unlock()
		if attached {
			attachedCalls++
		}
		return observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Moderator, ModerationRequired: true, Expiry: time.Now().Add(time.Hour)}, nil
	}
	var log events
	conn, _, err := dialWeb(t, webServer(t, &r, moderator, log.record), observe.WebPath+sid, webUI)
	require.NoError(t, err)
	assert.Equal(t, observation.ReasonNotGranted, present(t, conn))
	assert.False(t, r.Moderated(sid))
	mu.Lock()
	defer mu.Unlock()
	assert.Zero(t, attachedCalls)
	log.mu.Lock()
	defer log.mu.Unlock()
	require.Len(t, log.seen, 1)
	assert.Equal(t, observation.ConnectionRefused, log.seen[0].Type)
}

// Nothing is sent when the controller refuses, as it does for a session whose
// masking can not be guaranteed, when the token is for another session, or when
// no audit event can be written.
func TestWebHandler_SendsNothingUnless(t *testing.T) {
	disabled := func(context.Context, observation.Event) error { return errors.New("audit events are disabled") }
	other := func(context.Context, string, bool) (observe.Authorization, error) {
		return observe.Authorization{SessionId: "s_other", UserId: uid, Role: observation.Observer, Expiry: time.Now().Add(time.Hour)}, nil
	}
	refused := func(context.Context, string, bool) (observe.Authorization, error) {
		return observe.Authorization{}, observation.ErrRefused
	}
	for name, tc := range map[string]struct {
		confirm observe.Confirmer
		record  observe.Recorder
		want    observation.Reason
	}{
		"refused":         {refused, noRecord, observation.ReasonNotGranted},
		"another session": {other, noRecord, observation.ReasonNotGranted},
		"no audit":        {granted(time.Hour), disabled, observation.ReasonWorkerLost},
	} {
		var r observe.Registry
		b, release := r.Join(sid)
		stop := make(chan struct{})
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(time.Millisecond):
					_, _ = b.Write([]byte("secret"))
				}
			}
		}()
		conn, _, err := dialWeb(t, webServer(t, &r, tc.confirm, tc.record), observe.WebPath+sid, webUI)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, present(t, conn), name)
		close(stop)
		release()
	}
}

// Connections that have not presented a token are limited per client address.
func TestWebHandler_LimitsPending(t *testing.T) {
	var r observe.Registry
	_, release := r.Join(sid)
	defer release()
	h, err := observe.WebHandler(&r, func() observe.Confirmer { return granted(time.Hour) }, noRecord, []string{webUI}, time.Minute, time.Second)
	require.NoError(t, err)
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)

	status := 0
	opened := 0
	for range 40 {
		conn, got, err := dialWeb(t, s, observe.WebPath+sid, webUI)
		if err != nil {
			status = got
			break
		}
		opened++
		defer func() { _ = conn.CloseNow() }()
	}
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.Equal(t, 4, opened)
}

// The size of the terminal comes as text, and the output without what does more
// than draw.
func TestWebHandler_Watches(t *testing.T) {
	var r observe.Registry
	b, release := r.Join(sid)
	defer release()
	b.SetSize(100, 40)
	var log events
	conn, _, err := dialWeb(t, webServer(t, &r, granted(time.Hour), log.record), observe.WebPath+sid, webUI)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, conn.Write(ctx, websocket.MessageText, []byte("token")))

	kind, p, err := conn.Read(ctx)
	require.NoError(t, err)
	assert.Equal(t, websocket.MessageText, kind)
	assert.JSONEq(t, `{"cols":100,"rows":40}`, string(p))

	// A clipboard sequence between two words.
	_, err = b.Write([]byte("one\x1b]52;c;aGk=\x07two"))
	require.NoError(t, err)
	kind, p, err = conn.Read(ctx)
	require.NoError(t, err)
	assert.Equal(t, websocket.MessageBinary, kind)
	assert.Equal(t, "onetwo", string(p))

	// Sizes are bounded, and one without columns is ignored.
	b.SetSize(0, 10)
	b.SetSize(1<<31, 50)
	kind, p, err = conn.Read(ctx)
	require.NoError(t, err)
	assert.Equal(t, websocket.MessageText, kind)
	assert.JSONEq(t, `{"cols":1000,"rows":50}`, string(p))
}
