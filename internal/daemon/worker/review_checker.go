// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// errReviewUnchecked is fixed, so that nothing the controller or the
// connection says reaches the caller.
var errReviewUnchecked = errors.New("worker: the command review could not be checked")

// reviewChecker implements sshproxy.ReviewChecker by asking the controller, in
// a message encrypted with the worker's node credentials.
type reviewChecker struct {
	send func(context.Context, proto.Message) (proto.Message, error)
}

// CheckReview reports approved only for an answer to this very request: the
// response must repeat the session, rule, command hash and fresh nonce, which a
// relaying worker can neither write nor have from an earlier answer.
func (c reviewChecker) CheckReview(ctx context.Context, sessionId, ruleId string, commandSum []byte) (bool, error) {
	if c.send == nil || sessionId == "" || ruleId == "" || len(commandSum) == 0 {
		return false, errReviewUnchecked
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return false, errReviewUnchecked
	}
	// The sender gets its own copies, so the comparison is with what was made
	// here.
	resp, err := c.send(ctx, &pbs.CheckGuardrailReviewRequest{
		SessionId: sessionId, RuleId: ruleId, CommandSha256: bytes.Clone(commandSum),
		Nonce: bytes.Clone(nonce), SendTime: timestamppb.Now(),
	})
	if err != nil {
		return false, errReviewUnchecked
	}
	got, ok := resp.(*pbs.CheckGuardrailReviewResponse)
	if !ok || got.GetSessionId() != sessionId || got.GetRuleId() != ruleId ||
		!bytes.Equal(got.GetCommandSha256(), commandSum) || !bytes.Equal(got.GetNonce(), nonce) ||
		len(got.ProtoReflect().GetUnknown()) > 0 {
		return false, errReviewUnchecked
	}
	return got.GetApproved(), nil
}
