// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/paktek123/hadd/internal/termfilter"
)

// WebPath is followed by the ID of the session a browser watches.
const WebPath = "/v1/observe/"

// webOrigin returns an origin as a browser writes it in the Origin header. Only
// an https origin without a path is one a browser may be allowed from.
func webOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.Contains(u.Host, "*") {
		return "", errors.New("observe: a web origin must be https://host or https://host:port")
	}
	return "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443"), nil
}

// WebHandler serves observers that run in a web browser, as set out in
// docs/rfc/live-sessions-web-ui.md. NewWebListener serves it.
//
// A browser can not choose the TLS server name or protocols, so the session is
// named in the path, WebPath followed by its ID, and the certificate is one the
// browser trusts. The rest is as for Handler: the token is the first websocket
// message, the controller confirms it before anything is sent and every
// recheck, and attempts are limited.
//
// Only a request from one of origins is served. A browser watches only: a
// moderator is refused, because a browser answers a websocket ping also when
// nobody can see it. Output is filtered as for the command line client, and the
// size of the terminal is sent as a text message of JSON, {"cols":80,"rows":24}.
//
// The output is what the observers of the session are given, after the masking
// of the session. The controller refuses a session where that is not so.
func WebHandler(r *Registry, confirmer func() Confirmer, record Recorder, origins []string, tokenWait, recheck time.Duration) (http.Handler, error) {
	if r == nil || confirmer == nil || record == nil || len(origins) == 0 || tokenWait <= 0 || recheck <= 0 {
		return nil, errors.New("observe: the browser listener is missing a required setting")
	}
	allowed := make(map[string]bool, len(origins))
	for _, o := range origins {
		origin, err := webOrigin(o)
		if err != nil {
			return nil, err
		}
		allowed[origin] = true
	}
	limit := &limiter{}
	return http.HandlerFunc(func(wr http.ResponseWriter, req *http.Request) {
		confirm := confirmer()
		sessionId, named := strings.CutPrefix(req.URL.Path, WebPath)
		if confirm == nil || req.TLS == nil || !named || strings.Contains(sessionId, "/") ||
			!strings.HasPrefix(sessionId, globals.SessionPrefix+"_") {
			wr.WriteHeader(http.StatusNotFound)
			return
		}
		if o := req.Header.Values("Origin"); len(o) != 1 || !allowed[o[0]] {
			wr.WriteHeader(http.StatusForbidden)
			return
		}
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
		recordAttach := func(ctx context.Context, e observation.Event) error {
			err := record(ctx, e)
			if e.Type == observation.Attached && err == nil {
				done(false)
			}
			return err
		}

		// The origin was checked above, more strictly than Accept would.
		conn, err := websocket.Accept(wr, req, &websocket.AcceptOptions{Subprotocols: []string{ALPN}, InsecureSkipVerify: true})
		if err != nil {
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

		watchOnly := func(ctx context.Context, p string, attached bool) (Authorization, error) {
			auth, err := confirm(ctx, p, attached)
			switch {
			case err != nil:
				return Authorization{}, err
			case auth.SessionId != sessionId:
				return Authorization{}, fmt.Errorf("%w: another session", observation.ErrRefused)
			case auth.Role != observation.Observer:
				return Authorization{}, fmt.Errorf("%w: a browser only watches", observation.ErrRefused)
			}
			return auth, nil
		}
		ctx := conn.CloseRead(req.Context())
		var filtered bytes.Buffer
		filter := termfilter.New(&filtered)
		send := func(ctx context.Context, p []byte) error {
			filtered.Reset()
			if _, err := filter.Write(p); err != nil {
				return err
			}
			if filtered.Len() == 0 {
				return nil
			}
			return conn.Write(ctx, websocket.MessageBinary, filtered.Bytes())
		}
		size := func(ctx context.Context, s Size) error {
			msg, err := json.Marshal(s)
			if err != nil {
				return err
			}
			return conn.Write(ctx, websocket.MessageText, msg)
		}
		reason, attached := Serve(ctx, r, watchOnly, recordAttach, string(presented), recheck, send, WithSizes(size))
		failed = !attached && reason != observation.ReasonTooManyObservers &&
			reason != observation.ReasonWorkerLost && reason != observation.ReasonNotLive
		if !attached && reason != observation.ReasonLeft {
			_ = record(context.WithoutCancel(req.Context()), observation.Event{Type: observation.ConnectionRefused, SessionId: sessionId, Reason: reason})
		}
		_ = conn.Close(websocket.StatusNormalClosure, string(reason))
	}), nil
}
