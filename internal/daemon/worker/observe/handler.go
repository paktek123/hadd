// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/session/observation"
)

const (
	// ALPN is the TLS protocol name an observer offers. It is what makes the
	// worker shake hands without asking for a client certificate, so that an
	// observer needs none of the keys of the session.
	ALPN = "hadd-observe-v1"
	// Path is where an observer connects.
	Path = "/v1/observe"
	// maxPresentedLen is the longest token an observer may send.
	maxPresentedLen = 256
)

// Handler serves observers. An observer connects with TLS, naming the session
// as the server name, offering ALPN and then "http/1.1", pinning the session
// certificate and presenting none. It opens a websocket with the ALPN value as its subprotocol and sends its token as the
// first message. Output then arrives as binary messages, and the close reason
// says why it stopped. The observer can send nothing else.
// A Go client has to do the TLS handshake itself, in DialTLSContext:
// http.Transport drops the protocol names of TLSClientConfig from a websocket
// request.
//
// confirmer returns how to ask the controller, or nil when observers are not
// served. An observer has tokenWait to send its token and is confirmed again
// every recheck.
//
// Sessions the worker is not serving are answered without asking anyone, and
// attempts that are not attached yet, or were turned away, are limited.
func Handler(r *Registry, confirmer func() Confirmer, record Recorder, tokenWait, recheck time.Duration) http.Handler {
	limit := &limiter{}
	return http.HandlerFunc(func(wr http.ResponseWriter, req *http.Request) {
		var confirm Confirmer
		if confirmer != nil {
			confirm = confirmer()
		}
		// A client with a certificate is the user of a session, who has no
		// business here.
		if confirm == nil || record == nil || req.TLS == nil || len(req.TLS.PeerCertificates) != 0 ||
			!strings.HasPrefix(req.TLS.ServerName, globals.SessionPrefix+"_") {
			wr.WriteHeader(http.StatusNotFound)
			return
		}
		sessionId := req.TLS.ServerName
		if !r.Observable(sessionId) {
			wr.WriteHeader(http.StatusNotFound)
			return
		}
		done, ok := limit.admit(req.RemoteAddr)
		if !ok {
			wr.WriteHeader(http.StatusTooManyRequests)
			return
		}
		// Unless it is attached or says otherwise below, the attempt failed.
		failed := true
		defer func() { done(failed) }()
		// An attached observer no longer takes a place among the pending.
		recordAttach := func(ctx context.Context, e observation.Event) error {
			err := record(ctx, e)
			if e.Type == observation.Attached && err == nil {
				done(false)
			}
			return err
		}

		conn, err := websocket.Accept(wr, req, &websocket.AcceptOptions{Subprotocols: []string{ALPN}})
		if err != nil {
			// Accept has answered.
			return
		}
		defer func() { _ = conn.CloseNow() }()
		conn.SetReadLimit(maxPresentedLen)

		rctx, cancel := context.WithTimeout(req.Context(), tokenWait)
		defer cancel()
		_, presented, err := conn.Read(rctx)
		if err != nil {
			return
		}

		// The token must be for the session this connection was made to.
		bound := func(ctx context.Context, p string, attached bool) (Authorization, error) {
			auth, err := confirm(ctx, p, attached)
			if err == nil && auth.SessionId != sessionId {
				return Authorization{}, fmt.Errorf("%w: another session", observation.ErrRefused)
			}
			return auth, err
		}
		// CloseRead ends ctx when the observer leaves, and closes the
		// connection if they send anything more.
		ctx := conn.CloseRead(req.Context())
		// A moderator may be first: there is then no connection whose output
		// to subscribe to, so one is made for them to wait on. The controller
		// still decides whether the token is good for this session.
		if r.Awaits != nil && r.Awaits(sessionId) {
			_, release := r.Join(sessionId)
			defer release()
		}
		reason, attached := Serve(ctx, r, bound, recordAttach, string(presented), recheck, func(ctx context.Context, p []byte) error {
			return conn.Write(ctx, websocket.MessageBinary, p)
		}, WithReceipt(conn.Ping))
		// The limit is on guessing, not on a token that was good.
		failed = !attached && reason != observation.ReasonTooManyObservers &&
			reason != observation.ReasonWorkerLost && reason != observation.ReasonNotLive
		if !attached && reason != observation.ReasonLeft {
			_ = record(context.WithoutCancel(req.Context()), observation.Event{Type: observation.ConnectionRefused, SessionId: sessionId, Reason: reason})
		}
		_ = conn.Close(websocket.StatusNormalClosure, string(reason))
	})
}
