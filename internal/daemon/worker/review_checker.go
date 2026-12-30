// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
func (c reviewChecker) CheckReview(ctx context.Context, sessionId, ruleId string, command []byte) (bool, error) {
	return c.check(ctx, sessionId, ruleId, command, false, false)
}

// UseApproval is CheckReview without asking for a review.
func (c reviewChecker) UseApproval(ctx context.Context, sessionId, ruleId string, command []byte, ratedBlocked bool) (bool, error) {
	return c.check(ctx, sessionId, ruleId, command, true, ratedBlocked)
}

func (c reviewChecker) check(ctx context.Context, sessionId, ruleId string, command []byte, approvedOnly, ratedBlocked bool) (bool, error) {
	if c.send == nil || sessionId == "" || ruleId == "" || len(command) == 0 {
		return false, errReviewUnchecked
	}
	sum := sha256.Sum256(command)
	commandSum := sum[:]
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return false, errReviewUnchecked
	}
	// The sender gets its own copies, so the comparison is with what was made
	// here.
	resp, err := c.send(ctx, &pbs.CheckGuardrailReviewRequest{
		SessionId: sessionId, RuleId: ruleId, CommandSha256: bytes.Clone(commandSum), Command: bytes.Clone(command),
		Nonce: bytes.Clone(nonce), SendTime: timestamppb.Now(), ApprovedOnly: approvedOnly, RatedBlocked: ratedBlocked,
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
