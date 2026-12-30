// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestReviewChecker(t *testing.T) {
	sum := []byte("0123456789abcdef0123456789abcdef")
	answer := func(change func(*pbs.CheckGuardrailReviewResponse)) reviewChecker {
		return reviewChecker{send: func(_ context.Context, m proto.Message) (proto.Message, error) {
			req := m.(*pbs.CheckGuardrailReviewRequest)
			assert.True(t, req.GetSendTime().IsValid())
			resp := &pbs.CheckGuardrailReviewResponse{
				Approved: true, SessionId: req.GetSessionId(), RuleId: req.GetRuleId(),
				CommandSha256: req.GetCommandSha256(), Nonce: req.GetNonce(),
			}
			change(resp)
			return resp, nil
		}}
	}
	check := func(c reviewChecker) (bool, error) {
		return c.CheckReview(context.Background(), "s_1", "restart", sum)
	}

	ok, err := check(answer(func(*pbs.CheckGuardrailReviewResponse) {}))
	assert.NoError(t, err)
	assert.True(t, ok)
	ok, err = check(answer(func(r *pbs.CheckGuardrailReviewResponse) { r.Approved = false }))
	assert.NoError(t, err)
	assert.False(t, ok)

	for name, change := range map[string]func(*pbs.CheckGuardrailReviewResponse){
		"another session": func(r *pbs.CheckGuardrailReviewResponse) { r.SessionId = "s_2" },
		"another rule":    func(r *pbs.CheckGuardrailReviewResponse) { r.RuleId = "other" },
		"another command": func(r *pbs.CheckGuardrailReviewResponse) { r.CommandSha256 = []byte("x") },
		"another nonce":   func(r *pbs.CheckGuardrailReviewResponse) { r.Nonce = []byte("x") },
		"unknown field": func(r *pbs.CheckGuardrailReviewResponse) {
			r.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 999, protowire.VarintType), 1))
		},
	} {
		ok, err := check(answer(change))
		assert.ErrorIs(t, err, errReviewUnchecked, name)
		assert.False(t, ok, name)
	}
	for name, c := range map[string]reviewChecker{
		"no sender": {},
		"failing": {send: func(context.Context, proto.Message) (proto.Message, error) {
			return nil, errors.New("detail")
		}},
		"reflected": {send: func(_ context.Context, m proto.Message) (proto.Message, error) { return m, nil }},
	} {
		ok, err := check(c)
		assert.ErrorIs(t, err, errReviewUnchecked, name)
		assert.False(t, ok, name)
	}
}
