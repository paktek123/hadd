// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package teamscb authenticates a Microsoft Teams outgoing-webhook message and
// reads the one approve or deny command it carries
// (docs/rfc/notifications.md). It fails closed, and no error contains the
// request body, the signature or the security token.
//
// It is a library: nothing outside tests imports it, so no endpoint accepts a
// callback. A valid signature authenticates Teams, not permission: the caller
// must still map the user and authorize the decision.
package teamscb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// MaxBody is the largest request body accepted.
	MaxBody = 64 << 10
	// Window is how far the message timestamp may differ from the local clock.
	Window = 5 * time.Minute
	// minKeyLen is the shortest decoded security token accepted.
	minKeyLen = 32
	// maxSeen bounds the replay memory. When it is full, requests are refused.
	maxSeen = 4096
)

// Refusals. They carry no request content.
var (
	ErrConfig    = errors.New("teamscb: security token is missing or invalid")
	ErrSignature = errors.New("teamscb: request is not authentic")
	ErrStale     = errors.New("teamscb: message timestamp is missing or outside the window")
	ErrReplay    = errors.New("teamscb: message was already received")
	ErrBusy      = errors.New("teamscb: too many messages to remember")
	ErrPayload   = errors.New("teamscb: message is not one approve or deny command")
)

// Decision is what the user typed.
type Decision string

// Decisions.
const (
	Approve Decision = "approve"
	Deny    Decision = "deny"
)

// Action is an authenticated command.
type Action struct {
	TenantID  string
	UserID    string // the sender's Entra object id
	Decision  Decision
	RequestID string
}

var (
	guid      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	requestID = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	mention   = regexp.MustCompile(`^\s*<at>[^<>]*</at>`)
)

// Verifier checks messages signed with one outgoing-webhook security token. It
// is safe for concurrent use. Its replay memory is per process.
type Verifier struct {
	key []byte
	now func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time // message id to the time it can be forgotten
}

// NewVerifier takes the base64 security token Teams shows when the webhook is
// created. A nil now uses time.Now.
func NewVerifier(token string, now func() time.Time) (*Verifier, error) {
	key, err := base64.StdEncoding.DecodeString(token)
	if err != nil || len(key) < minKeyLen {
		return nil, ErrConfig
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{key: key, now: now, seen: map[string]time.Time{}}, nil
}

// Verify authenticates a request from its headers and raw body, then parses it.
// The signature is checked before anything in the body is read. Teams signs no
// timestamp header, so the message's own signed timestamp and id are used
// against replay.
func (v *Verifier) Verify(header http.Header, body []byte) (Action, error) {
	if v == nil || len(v.key) == 0 {
		return Action{}, ErrConfig
	}
	if len(body) == 0 || len(body) > MaxBody {
		return Action{}, ErrPayload
	}
	auth := header.Values("Authorization")
	if len(auth) != 1 {
		return Action{}, ErrSignature
	}
	given, ok := strings.CutPrefix(auth[0], "HMAC ")
	mac := hmac.New(sha256.New, v.key)
	mac.Write(body)
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !ok || !hmac.Equal([]byte(want), []byte(given)) {
		return Action{}, ErrSignature
	}

	var m struct {
		Type      string `json:"type"`
		ID        string `json:"id"`
		Timestamp string `json:"timestamp"`
		Text      string `json:"text"`
		From      struct {
			AadObjectID string `json:"aadObjectId"`
		} `json:"from"`
		ChannelData struct {
			Tenant struct {
				ID string `json:"id"`
			} `json:"tenant"`
		} `json:"channelData"`
	}
	if err := json.Unmarshal(body, &m); err != nil || m.ID == "" || len(m.ID) > 256 {
		return Action{}, ErrPayload
	}
	sent, err := time.Parse(time.RFC3339, m.Timestamp)
	if err != nil {
		return Action{}, ErrStale
	}
	now := v.now()
	if d := now.Sub(sent); d > Window || d < -Window {
		return Action{}, ErrStale
	}
	if err := v.remember(m.ID, now, sent.Add(Window)); err != nil {
		return Action{}, err
	}

	if m.Type != "message" || !guid.MatchString(m.From.AadObjectID) || !guid.MatchString(m.ChannelData.Tenant.ID) {
		return Action{}, ErrPayload
	}
	// The command follows the mention of the webhook. Anything else in the
	// text, including quoted or extra words, refuses the message.
	loc := mention.FindStringIndex(m.Text)
	if loc == nil {
		return Action{}, ErrPayload
	}
	fields := strings.Fields(strings.ReplaceAll(m.Text[loc[1]:], "&nbsp;", " "))
	if len(fields) != 2 || !requestID.MatchString(fields[1]) {
		return Action{}, ErrPayload
	}
	a := Action{TenantID: m.ChannelData.Tenant.ID, UserID: m.From.AadObjectID, RequestID: fields[1]}
	switch fields[0] {
	case string(Approve):
		a.Decision = Approve
	case string(Deny):
		a.Decision = Deny
	default:
		return Action{}, ErrPayload
	}
	return a, nil
}

// remember records a message id until that message would be stale.
func (v *Verifier) remember(id string, now, until time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, t := range v.seen {
		if now.After(t) {
			delete(v.seen, k)
		}
	}
	if _, ok := v.seen[id]; ok {
		return ErrReplay
	}
	if len(v.seen) >= maxSeen {
		return ErrBusy
	}
	v.seen[id] = until
	return nil
}
