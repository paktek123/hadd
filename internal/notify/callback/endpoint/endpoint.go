// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package endpoint is the HTTP handler of one chat approval callback
// (docs/rfc/notifications.md). It authenticates the chat service, maps the chat
// user, and hands the decision to decide.Decider. Every failure refuses.
//
// The controller serves one Handler per configured chat_callback block on the
// API listener. Approve is taken only for a request that was shown in full to
// that callback's destination.
package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/notify/callback/decide"
	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/paktek123/hadd/internal/notify/callback/slackcb"
	"github.com/paktek123/hadd/internal/notify/callback/teamscb"
)

// MaxBody is the largest request body read.
const MaxBody = 64 << 10

// Reasons the handler records for a call it refuses itself, next to the ones in
// package decide.
const (
	ReasonNotMapped = "not_mapped"
	ReasonNotShown  = "not_shown"
)

// Why a request failed authentication.
const (
	UnverifiedSignature = "bad_signature"
	UnverifiedStale     = "stale"
	UnverifiedReplay    = "replayed"
	UnverifiedOther     = "malformed"
)

func unverifiedReason(err error) string {
	switch {
	case errors.Is(err, teamscb.ErrSignature), errors.Is(err, slackcb.ErrSignature):
		return UnverifiedSignature
	case errors.Is(err, teamscb.ErrStale), errors.Is(err, slackcb.ErrStale):
		return UnverifiedStale
	case errors.Is(err, teamscb.ErrReplay), errors.Is(err, slackcb.ErrReplay):
		return UnverifiedReplay
	}
	return UnverifiedOther
}

// Errors. None carries anything from a request.
var (
	ErrConfig = errors.New("endpoint: callback is not fully configured")
	// ErrBusy is returned by a Verify function that cannot take the request now.
	ErrBusy = errors.New("endpoint: too many requests")
)

// Call is an authenticated command from a chat service.
type Call struct {
	Workspace, ChatUser, RequestID string
	Approve                        bool
}

// Verify authenticates a request from its headers and raw body and reads the
// command. An error means nothing in the request may be used.
type Verify func(header http.Header, body []byte) (Call, error)

// Slack adapts a Slack verifier.
func Slack(v *slackcb.Verifier) Verify {
	return func(h http.Header, body []byte) (Call, error) {
		a, err := v.Verify(h, body)
		if errors.Is(err, slackcb.ErrBusy) {
			return Call{}, ErrBusy
		}
		if err != nil {
			return Call{}, err
		}
		return Call{Workspace: a.WorkspaceID, ChatUser: a.UserID, RequestID: a.RequestID, Approve: a.Decision == slackcb.Approve}, nil
	}
}

// Teams adapts a Teams verifier.
func Teams(v *teamscb.Verifier) Verify {
	return func(h http.Header, body []byte) (Call, error) {
		a, err := v.Verify(h, body)
		if errors.Is(err, teamscb.ErrBusy) {
			return Call{}, ErrBusy
		}
		if err != nil {
			return Call{}, err
		}
		return Call{Workspace: a.TenantID, ChatUser: a.UserID, RequestID: a.RequestID, Approve: a.Decision == teamscb.Approve}, nil
	}
}

// Config describes one callback. Every field is required.
type Config struct {
	Name     string
	Provider identity.Provider
	Verify   Verify
	Users    *identity.Map
	Decider  *decide.Decider
	// Shown reports whether the request's notification showed the requester,
	// every target, the scope and the duration. Without that it cannot be
	// approved from chat.
	Shown func(ctx context.Context, requestID string) bool
	// Refused records a request that failed authentication. reason is one of
	// the Unverified constants; nothing from the request is passed.
	Refused func(ctx context.Context, reason string)
	// PerSecond and Burst limit requests to this callback, counted before they
	// are authenticated.
	PerSecond float64
	Burst     int
}

// Handler serves one callback.
type Handler struct {
	cfg Config
	now func() time.Time

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// New returns the handler, or ErrConfig. A nil now uses time.Now.
func New(cfg Config, now func() time.Time) (*Handler, error) {
	if cfg.Name == "" || (cfg.Provider != identity.Slack && cfg.Provider != identity.Teams) ||
		cfg.Verify == nil || cfg.Users == nil || cfg.Decider == nil || cfg.Decider.Audit == nil ||
		cfg.Shown == nil || cfg.Refused == nil || cfg.PerSecond <= 0 || cfg.Burst < 1 {
		return nil, ErrConfig
	}
	if now == nil {
		now = time.Now
	}
	return &Handler{cfg: cfg, now: now, tokens: float64(cfg.Burst), last: now()}, nil
}

func (h *Handler) allow() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if d := now.Sub(h.last).Seconds(); d > 0 {
		h.tokens = min(h.tokens+d*h.cfg.PerSecond, float64(h.cfg.Burst))
		h.last = now
	}
	if h.tokens < 1 {
		return false
	}
	h.tokens--
	return true
}

// ServeHTTP answers without a body until the request is authenticated.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.TLS == nil:
		w.WriteHeader(http.StatusForbidden)
		return
	case r.Method != http.MethodPost:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	case !h.allow():
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	call, err := h.cfg.Verify(r.Header, body)
	switch {
	case errors.Is(err, ErrBusy):
		w.WriteHeader(http.StatusTooManyRequests)
		return
	case err != nil:
		h.cfg.Refused(r.Context(), unverifiedReason(err))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	text := "The decision was not permitted."
	if h.apply(r.Context(), call) == nil {
		text = "The decision was recorded."
	}
	w.Header().Set("Content-Type", "application/json")
	// Teams shows this message; Slack ignores the body.
	_ = json.NewEncoder(w).Encode(map[string]string{"type": "message", "text": text})
}

func (h *Handler) apply(ctx context.Context, c Call) error {
	userID, err := h.cfg.Users.Lookup(h.cfg.Provider, c.Workspace, c.ChatUser)
	if err != nil {
		return h.refuse(ctx, c, "", ReasonNotMapped)
	}
	if c.Approve && !h.cfg.Shown(ctx, c.RequestID) {
		return h.refuse(ctx, c, userID, ReasonNotShown)
	}
	return h.cfg.Decider.Apply(ctx, decide.Call{
		Callback: h.cfg.Name, Provider: string(h.cfg.Provider),
		UserID: userID, RequestID: c.RequestID, Approve: c.Approve,
	})
}

// refuse records a call that never reaches the Decider.
func (h *Handler) refuse(ctx context.Context, c Call, userID, reason string) error {
	decision := "deny"
	if c.Approve {
		decision = "approve"
	}
	if h.cfg.Decider.Audit(ctx, decide.Record{
		Callback: h.cfg.Name, Provider: string(h.cfg.Provider), UserID: userID, RequestID: c.RequestID,
		Decision: decision, Outcome: "refused", Reason: reason,
	}) != nil {
		return decide.ErrAudit
	}
	return decide.ErrRefused
}
