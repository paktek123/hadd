// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package endpoint

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/notify/callback/decide"
	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/paktek123/hadd/internal/notify/callback/slackcb"
	"github.com/paktek123/hadd/internal/notify/callback/teamscb"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secret = "test-signing-secret-test-signing-secret"

type service struct{ approved, denied []string }

func (s *service) Approve(_ context.Context, _ accessrequest.Actor, id string) (accessrequest.Request, error) {
	s.approved = append(s.approved, id)
	return accessrequest.Request{}, nil
}

func (s *service) Deny(_ context.Context, _ accessrequest.Actor, id string) (accessrequest.Request, error) {
	s.denied = append(s.denied, id)
	return accessrequest.Request{}, nil
}

type fixture struct {
	h       *Handler
	svc     *service
	records []decide.Record
	shown   bool
	now     time.Time
	// unverified holds the reasons of requests that failed authentication.
	unverified []string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{svc: &service{}, shown: true, now: time.Unix(1_800_000_000, 0)}
	clock := func() time.Time { return f.now }
	v, err := slackcb.NewVerifier([]byte(secret), clock)
	require.NoError(t, err)
	users, err := identity.New([]identity.Entry{{Provider: identity.Slack, Workspace: "T0001", ChatUser: "U0001", UserID: "u_1234567890"}})
	require.NoError(t, err)
	f.h, err = New(Config{
		Name: "ops", Provider: identity.Slack, Verify: Slack(v), Users: users, PerSecond: 1, Burst: 100,
		Shown:   func(context.Context, string) bool { return f.shown },
		Refused: func(_ context.Context, reason string) { f.unverified = append(f.unverified, reason) },
		Decider: &decide.Decider{
			Service: f.svc,
			Actor: func(_ context.Context, u, _ string) (accessrequest.Actor, error) {
				return accessrequest.Actor{Id: u}, nil
			},
			Allowed: func(context.Context, string, string, action.Type) bool { return true },
			Audit: func(_ context.Context, r decide.Record) error {
				f.records = append(f.records, r)
				return nil
			},
		},
	}, clock)
	require.NoError(t, err)
	return f
}

// press builds a signed button press. seq makes each one distinct.
func (f *fixture) press(user, actionID string, seq int) *http.Request {
	body := url.Values{"payload": {`{"type":"block_actions","team":{"id":"T0001"},"user":{"id":"` + user +
		`"},"actions":[{"action_id":"` + actionID + `","value":"ar_` + strconv.Itoa(seq) + `"}]}`}}.Encode()
	ts := strconv.FormatInt(f.now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":" + body))
	r := httptest.NewRequest(http.MethodPost, "https://hadd.example.invalid/cb", strings.NewReader(body))
	r.Header.Set("X-Slack-Request-Timestamp", ts)
	r.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	return r
}

func (f *fixture) serve(r *http.Request) (int, string) {
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestDecisions(t *testing.T) {
	f := setup(t)
	code, body := f.serve(f.press("U0001", slackcb.ActionApprove, 1))
	assert.Equal(t, http.StatusOK, code)
	assert.Contains(t, body, "was recorded")
	_, body = f.serve(f.press("U0001", slackcb.ActionDeny, 2))
	assert.Contains(t, body, "was recorded")
	assert.Equal(t, []string{"ar_1"}, f.svc.approved)
	assert.Equal(t, []string{"ar_2"}, f.svc.denied)

	// Not shown in full: no approval, but a deny is still taken.
	f.shown = false
	_, body = f.serve(f.press("U0001", slackcb.ActionApprove, 3))
	assert.Contains(t, body, "not permitted")
	assert.Equal(t, ReasonNotShown, f.records[len(f.records)-1].Reason)
	_, body = f.serve(f.press("U0001", slackcb.ActionDeny, 4))
	assert.Contains(t, body, "was recorded")

	_, body = f.serve(f.press("U9999", slackcb.ActionDeny, 5))
	assert.Contains(t, body, "not permitted")
	last := f.records[len(f.records)-1]
	assert.Equal(t, ReasonNotMapped, last.Reason)
	assert.Empty(t, last.UserID)
	assert.Equal(t, []string{"ar_1"}, f.svc.approved)
	assert.Equal(t, []string{"ar_2", "ar_4"}, f.svc.denied)
}

func TestRefusedBeforeAuthentication(t *testing.T) {
	f := setup(t)
	bad := f.press("U0001", slackcb.ActionApprove, 1)
	bad.Header.Set("X-Slack-Signature", "v0=00")
	plain := f.press("U0001", slackcb.ActionApprove, 1)
	plain.TLS = nil
	get := f.press("U0001", slackcb.ActionApprove, 1)
	get.Method = http.MethodGet
	big := httptest.NewRequest(http.MethodPost, "https://hadd.example.invalid/cb", strings.NewReader(strings.Repeat("a", MaxBody+1)))
	for name, c := range map[string]struct {
		r    *http.Request
		code int
	}{
		"signature": {bad, http.StatusUnauthorized},
		"no tls":    {plain, http.StatusForbidden},
		"method":    {get, http.StatusMethodNotAllowed},
		"too big":   {big, http.StatusUnauthorized},
	} {
		code, body := f.serve(c.r)
		assert.Equal(t, c.code, code, name)
		assert.Empty(t, body, name)
	}
	assert.Empty(t, f.records)
	assert.Empty(t, f.svc.approved)

	f.serve(f.press("U0001", slackcb.ActionDeny, 7))
	code, _ := f.serve(f.press("U0001", slackcb.ActionDeny, 7))
	assert.Equal(t, http.StatusUnauthorized, code, "replay")
	assert.Len(t, f.svc.denied, 1)
	// Only requests that failed authentication are reported, by fixed reason.
	assert.ElementsMatch(t, []string{UnverifiedSignature, UnverifiedReplay}, f.unverified)
}

func TestRateLimit(t *testing.T) {
	f := setup(t)
	f.h.tokens = 1
	code, _ := f.serve(f.press("U0001", slackcb.ActionDeny, 1))
	assert.Equal(t, http.StatusOK, code)
	code, _ = f.serve(f.press("U0001", slackcb.ActionDeny, 2))
	assert.Equal(t, http.StatusTooManyRequests, code)
	f.now = f.now.Add(time.Second)
	code, _ = f.serve(f.press("U0001", slackcb.ActionDeny, 3))
	assert.Equal(t, http.StatusOK, code)
}

func TestNewRefusesMissingParts(t *testing.T) {
	_, err := New(Config{}, nil)
	require.ErrorIs(t, err, ErrConfig)
}

func TestUnverifiedReason(t *testing.T) {
	for err, want := range map[error]string{
		teamscb.ErrSignature:   UnverifiedSignature,
		slackcb.ErrSignature:   UnverifiedSignature,
		teamscb.ErrStale:       UnverifiedStale,
		slackcb.ErrReplay:      UnverifiedReplay,
		errors.New("anything"): UnverifiedOther,
	} {
		assert.Equal(t, want, unverifiedReason(err), err)
	}
}
