// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/db"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/guardrails/reviewcheck"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// reviewCheckNonceLength is the length of the nonce of a check.
const reviewCheckNonceLength = 32

// reviewCheckMaxAge is how far the send time of a check may be from the
// controller's clock, in either direction.
const reviewCheckMaxAge = time.Minute

// nonceMemory holds the nonces answered within the time a request stays fresh,
// so that a relaying worker cannot have one answered again. It is per
// controller process: another controller accepts a copy that is still fresh.
type nonceMemory struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// first records nonce until it can no longer be fresh and reports whether it
// was not yet recorded.
func (m *nonceMemory) first(nonce []byte, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for n, until := range m.seen {
		if now.After(until) {
			delete(m.seen, n)
		}
	}
	if _, ok := m.seen[string(nonce)]; ok {
		return false
	}
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	m.seen[string(nonce)] = now.Add(2 * reviewCheckMaxAge)
	return true
}

// guardrailReviewCheckTypes describes the messages to both sides.
type guardrailReviewCheckTypes struct{}

func (guardrailReviewCheckTypes) Encrypted() bool { return true }

func (guardrailReviewCheckTypes) AllocRequest() proto.Message {
	return &pbs.CheckGuardrailReviewRequest{}
}

func (guardrailReviewCheckTypes) AllocResponse() proto.Message {
	return &pbs.CheckGuardrailReviewResponse{}
}

func init() {
	// The worker needs the types to send the message. It can only fail for a
	// missing argument.
	_ = registerUpstreamMessageTypeSpecifier(context.Background(), pbs.MsgType_MSG_TYPE_CHECK_GUARDRAIL_REVIEW, guardrailReviewCheckTypes{})
}

type guardrailReviewCheckHandler struct {
	guardrailReviewCheckTypes
	reader        db.Reader
	writer        db.Writer
	serversRepoFn common.ServersRepoFactory
	answered      nonceMemory
}

var _ UpstreamMessageHandler = (*guardrailReviewCheckHandler)(nil)

// NewGuardrailReviewCheckHandler returns the controller's handler for
// MSG_TYPE_CHECK_GUARDRAIL_REVIEW.
func NewGuardrailReviewCheckHandler(ctx context.Context, reader db.Reader, writer db.Writer, serversRepoFn common.ServersRepoFactory) (UpstreamMessageHandler, error) {
	const op = "handlers.NewGuardrailReviewCheckHandler"
	if util.IsNil(reader) || util.IsNil(writer) || serversRepoFn == nil {
		return nil, herrors.New(ctx, herrors.InvalidParameter, op, "missing database or servers repository")
	}
	return &guardrailReviewCheckHandler{reader: reader, writer: writer, serversRepoFn: serversRepoFn}, nil
}

// Handler answers the worker that sent the message.
func (h *guardrailReviewCheckHandler) Handler(ctx context.Context, request proto.Message) (proto.Message, error) {
	const op = "handlers.(guardrailReviewCheckHandler).Handler"
	refused := status.Error(codes.PermissionDenied, "guardrail review check refused")
	failed := status.Error(codes.Internal, "guardrail review check failed")

	keyId := authenticatedWorkerKeyId(ctx)
	req, ok := request.(*pbs.CheckGuardrailReviewRequest)
	if keyId == "" || !ok || req.GetSessionId() == "" || !validRuleId(req.GetRuleId()) ||
		len(req.GetCommandSha256()) != sha256.Size || len(req.GetNonce()) != reviewCheckNonceLength ||
		len(req.ProtoReflect().GetUnknown()) > 0 || !req.GetSendTime().IsValid() {
		return nil, refused
	}
	now := time.Now()
	if age := now.Sub(req.GetSendTime().AsTime()); age > reviewCheckMaxAge || age < -reviewCheckMaxAge {
		return nil, refused
	}
	repo, err := h.serversRepoFn()
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	workerId, err := repo.LookupWorkerIdByKeyId(ctx, keyId)
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	if workerId == "" || !h.answered.first(req.GetNonce(), now) {
		return nil, refused
	}
	res, err := reviewcheck.Check(ctx, h.reader, h.writer, reviewcheck.Request{
		SessionId: req.GetSessionId(), RuleId: req.GetRuleId(), WorkerId: workerId, CommandSum: req.GetCommandSha256(),
	})
	switch {
	case errors.Is(err, reviewcheck.ErrRefused):
		return nil, refused
	case err != nil:
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	msg := "guardrail review is waiting for a decision"
	if res.Approved {
		msg = "guardrail review approval used"
	}
	// Ids only: never the command or its hash.
	event.WriteSysEvent(ctx, op, msg, "review_id", res.ReviewId, "rule_id", req.GetRuleId(),
		"session_id", req.GetSessionId(), "user_id", res.RequesterId, "target_id", res.TargetId, "worker_id", workerId)
	return &pbs.CheckGuardrailReviewResponse{
		Approved:      res.Approved,
		ReviewId:      res.ReviewId,
		SessionId:     req.GetSessionId(),
		RuleId:        req.GetRuleId(),
		CommandSha256: req.GetCommandSha256(),
		Nonce:         req.GetNonce(),
	}, nil
}

// validRuleId reports whether id can name a rule in the store and the events.
func validRuleId(id string) bool {
	return id != "" && len(id) <= guardrails.MaxRuleIDLen &&
		!strings.ContainsFunc(id, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
