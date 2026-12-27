// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observation

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAllow(t *testing.T) {
	ok := Request{Role: Observer, UserId: "u_2", SessionUserId: "u_1", Granted: true, Live: true, Recorded: true, MaskingHonored: true}
	reason, err := Allow(ok)
	assert.NoError(t, err)
	assert.Equal(t, ReasonNone, reason)
	mod := ok
	mod.Role = Moderator
	_, err = Allow(mod)
	assert.NoError(t, err)

	for want, change := range map[Reason]func(*Request){
		ReasonNotGranted:  func(r *Request) { r.Granted = false },
		ReasonOwnSession:  func(r *Request) { r.UserId = r.SessionUserId },
		ReasonNotLive:     func(r *Request) { r.Live = false },
		ReasonNotRecorded: func(r *Request) { r.Recorded = false },
		ReasonNotMasked:   func(r *Request) { r.MaskingHonored = false },
	} {
		for _, role := range []Role{Observer, Moderator} {
			r := ok
			r.Role = role
			change(&r)
			reason, err := Allow(r)
			assert.ErrorIs(t, err, ErrRefused)
			assert.Equal(t, want, reason)
		}
	}
	for _, r := range []Request{{}, {Role: "read", UserId: "a", SessionUserId: "b"}, {Role: Observer, SessionUserId: "b"}} {
		reason, err := Allow(r)
		assert.ErrorIs(t, err, ErrRefused)
		assert.Equal(t, ReasonInvalidRequest, reason)
	}
}

func TestEventValidate(t *testing.T) {
	for _, e := range []Event{
		{Type: Attached, SessionId: "s", UserId: "u", Role: Observer},
		{Type: Detached, SessionId: "s", UserId: "u", Role: Moderator, Reason: ReasonLeft},
		{Type: Terminated, SessionId: "s", UserId: "u", Role: Moderator},
		{Type: ConnectionRefused, SessionId: "s", Reason: ReasonNoModerator},
	} {
		assert.NoError(t, e.Validate(), e)
	}
	for _, e := range []Event{
		{},
		{Type: Attached, SessionId: "s"},
		{Type: Detached, SessionId: "s", UserId: "u", Role: Observer},
		{Type: Terminated, SessionId: "s", UserId: "u", Role: Observer},
		{Type: ConnectionRefused, SessionId: "s"},
		{Type: Detached, SessionId: "s", UserId: "u", Role: Observer, Reason: "free text"},
		{Type: "other", SessionId: "s"},
	} {
		assert.Error(t, e.Validate(), e)
	}
}
