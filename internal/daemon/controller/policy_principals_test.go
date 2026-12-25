// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/policyhook"
	"github.com/stretchr/testify/assert"
)

type recordingAuthorizer struct {
	calls int
	in    policyhook.Input
}

func (r *recordingAuthorizer) Authorize(_ context.Context, _ string, _ bool, in policyhook.Input) (policyhook.Decision, policyhook.Reason) {
	r.calls++
	r.in = in
	return policyhook.Allow, policyhook.ReasonAllow
}

func TestPrincipalAuthorizer(t *testing.T) {
	ctx := context.Background()
	next := &recordingAuthorizer{}
	a := withPrincipals(next, func(_ context.Context, userId string) ([]string, []string, error) {
		assert.Equal(t, "u_1", userId)
		return []string{"g_1"}, []string{"r_1", "r_2"}, nil
	})
	d, _ := a.Authorize(ctx, "req", true, policyhook.Input{UserID: "u_1"})
	assert.Equal(t, policyhook.Allow, d)
	assert.Equal(t, []string{"g_1"}, next.in.GroupIDs)
	assert.Equal(t, []string{"r_1", "r_2"}, next.in.RoleIDs)

	// A failed lookup denies without asking the authorizer.
	for _, lookup := range []principalsLookup{
		func(context.Context, string) ([]string, []string, error) { return nil, nil, errors.New("down") },
		iamPrincipals(nil),
	} {
		next := &recordingAuthorizer{}
		d, r := withPrincipals(next, lookup).Authorize(ctx, "req", true, policyhook.Input{UserID: "u_1"})
		assert.Equal(t, policyhook.Deny, d)
		assert.Equal(t, policyhook.ReasonError, r)
		assert.Zero(t, next.calls)
	}
}
