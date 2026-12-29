// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package slackcb authenticates a Slack button press on an access request
// message and reads the one decision it carries (docs/rfc/notifications.md).
// It fails closed, and no error contains the request body, the signature or the
// signing secret.
//
// The controller configuration does not accept a Slack callback yet, so no
// endpoint takes one. A valid signature authenticates Slack, not permission: the caller
// must still map the user and authorize the decision.
package slackcb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	// MaxBody is the largest request body accepted.
	MaxBody = 64 << 10
	// Window is how far the request timestamp may differ from the local clock.
	Window = 5 * time.Minute
	// MinSecretLen is the shortest signing secret accepted.
	MinSecretLen = 32
	// maxSeen bounds the replay memory. When it is full, requests are refused.
	maxSeen = 4096
)

// Refusals. They carry no request content.
var (
	ErrConfig    = errors.New("slackcb: signing secret is missing or too short")
	ErrSignature = errors.New("slackcb: request is not authentic")
	ErrStale     = errors.New("slackcb: request timestamp is outside the window")
	ErrReplay    = errors.New("slackcb: request was already received")
	ErrBusy      = errors.New("slackcb: too many requests to remember")
	ErrPayload   = errors.New("slackcb: payload is not one approve or deny action")
)

// Decision is what the user pressed.
type Decision string

// Decisions.
const (
	Approve Decision = "approve"
	Deny    Decision = "deny"
)

// The action ids of the two buttons.
const (
	ActionApprove = "hadd_approve"
	ActionDeny    = "hadd_deny"
)

// Action is an authenticated button press.
type Action struct {
	WorkspaceID string
	UserID      string
	Decision    Decision
	RequestID   string
}

var (
	slackID   = regexp.MustCompile(`^[A-Z0-9]{2,32}$`)
	requestID = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
)

// Verifier checks requests signed with one signing secret. It is safe for
// concurrent use. Its replay memory is per process.
type Verifier struct {
	secret []byte
	now    func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time // signature to the time it can be forgotten
}

// NewVerifier returns a Verifier for the signing secret. A nil now uses
// time.Now.
func NewVerifier(secret []byte, now func() time.Time) (*Verifier, error) {
	if len(secret) < MinSecretLen {
		return nil, ErrConfig
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{secret: append([]byte(nil), secret...), now: now, seen: map[string]time.Time{}}, nil
}

// Verify authenticates a request from its headers and raw body, then parses it.
// The signature is checked before anything in the body is read.
func (v *Verifier) Verify(header http.Header, body []byte) (Action, error) {
	if v == nil || len(v.secret) == 0 {
		return Action{}, ErrConfig
	}
	if len(body) == 0 || len(body) > MaxBody {
		return Action{}, ErrPayload
	}
	stamps, sigs := header.Values("X-Slack-Request-Timestamp"), header.Values("X-Slack-Signature")
	if len(stamps) != 1 || len(sigs) != 1 {
		return Action{}, ErrSignature
	}
	mac := hmac.New(sha256.New, v.secret)
	mac.Write([]byte("v0:" + stamps[0] + ":"))
	mac.Write(body)
	want := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(sigs[0])) {
		return Action{}, ErrSignature
	}
	secs, err := strconv.ParseInt(stamps[0], 10, 64)
	if err != nil {
		return Action{}, ErrStale
	}
	now, sent := v.now(), time.Unix(secs, 0)
	if d := now.Sub(sent); d > Window || d < -Window {
		return Action{}, ErrStale
	}
	if err := v.remember(want, now, sent.Add(Window)); err != nil {
		return Action{}, err
	}
	return parse(body)
}

// remember records a signature until the request it signs would be stale.
func (v *Verifier) remember(sig string, now, until time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, t := range v.seen {
		if now.After(t) {
			delete(v.seen, k)
		}
	}
	if _, ok := v.seen[sig]; ok {
		return ErrReplay
	}
	if len(v.seen) >= maxSeen {
		return ErrBusy
	}
	v.seen[sig] = until
	return nil
}

func parse(body []byte) (Action, error) {
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form["payload"]) != 1 {
		return Action{}, ErrPayload
	}
	var p struct {
		Type string `json:"type"`
		Team struct {
			ID string `json:"id"`
		} `json:"team"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Actions []struct {
			ActionID string `json:"action_id"`
			Value    string `json:"value"`
		} `json:"actions"`
	}
	if err := json.Unmarshal([]byte(form.Get("payload")), &p); err != nil {
		return Action{}, ErrPayload
	}
	if p.Type != "block_actions" || len(p.Actions) != 1 ||
		!slackID.MatchString(p.Team.ID) || !slackID.MatchString(p.User.ID) ||
		!requestID.MatchString(p.Actions[0].Value) {
		return Action{}, ErrPayload
	}
	a := Action{WorkspaceID: p.Team.ID, UserID: p.User.ID, RequestID: p.Actions[0].Value}
	switch p.Actions[0].ActionID {
	case ActionApprove:
		a.Decision = Approve
	case ActionDeny:
		a.Decision = Deny
	default:
		return Action{}, ErrPayload
	}
	return a, nil
}
