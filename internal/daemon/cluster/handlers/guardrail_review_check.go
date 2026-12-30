// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/db"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/guardrails/reviewcheck"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
	"github.com/paktek123/hadd/internal/kms"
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
	commands      *reviewdb.CommandStore
	notifier      ReviewNotifier
}

// ReviewNotifier is told about each new review. It must not block.
type ReviewNotifier interface {
	ReviewRequested(reviewId, projectId string)
}

var _ UpstreamMessageHandler = (*guardrailReviewCheckHandler)(nil)

// NewGuardrailReviewCheckHandler returns the controller's handler for
// MSG_TYPE_CHECK_GUARDRAIL_REVIEW.
func NewGuardrailReviewCheckHandler(ctx context.Context, reader db.Reader, writer db.Writer, serversRepoFn common.ServersRepoFactory, kmsRepo kms.GetWrapperer, notifier ...ReviewNotifier) (UpstreamMessageHandler, error) {
	const op = "handlers.NewGuardrailReviewCheckHandler"
	if util.IsNil(reader) || util.IsNil(writer) || serversRepoFn == nil || util.IsNil(kmsRepo) {
		return nil, herrors.New(ctx, herrors.InvalidParameter, op, "missing database, servers repository or kms")
	}
	commands, err := reviewdb.NewCommandStore(reader, writer, kmsRepo)
	if err != nil {
		return nil, herrors.New(ctx, herrors.Internal, op, "the command store could not be built")
	}
	h := &guardrailReviewCheckHandler{reader: reader, writer: writer, serversRepoFn: serversRepoFn, commands: commands}
	if len(notifier) > 0 {
		h.notifier = notifier[0]
	}
	return h, nil
}

// Handler answers the worker that sent the message.
func (h *guardrailReviewCheckHandler) Handler(ctx context.Context, request proto.Message) (proto.Message, error) {
	const op = "handlers.(guardrailReviewCheckHandler).Handler"
	refused := status.Error(codes.PermissionDenied, "guardrail review check refused")
	failed := status.Error(codes.Internal, "guardrail review check failed")

	keyId := authenticatedWorkerKeyId(ctx)
	req, ok := request.(*pbs.CheckGuardrailReviewRequest)
	if keyId == "" || !ok || req.GetSessionId() == "" || !validRuleId(req.GetRuleId()) ||
		!commandMatches(req.GetCommand(), req.GetCommandSha256()) || len(req.GetNonce()) != reviewCheckNonceLength ||
		len(req.ProtoReflect().GetUnknown()) > 0 || !req.GetSendTime().IsValid() ||
		(req.GetRatedBlocked() && !req.GetApprovedOnly()) {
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
	if workerId == "" {
		return nil, refused
	}
	// Recorded in the database, so that no controller answers a copy. A
	// request can be up to reviewCheckMaxAge old or ahead when recorded.
	first, err := reviewcheck.FirstRequest(ctx, h.writer, req.GetNonce(), 3*reviewCheckMaxAge)
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	if !first {
		return nil, refused
	}
	res, err := reviewcheck.Check(ctx, h.reader, h.writer, reviewcheck.Request{
		SessionId: req.GetSessionId(), RuleId: req.GetRuleId(), WorkerId: workerId, CommandSum: req.GetCommandSha256(),
		ApprovedOnly: req.GetApprovedOnly(),
		RatedBlocked: req.GetRatedBlocked(),
	})
	switch {
	case errors.Is(err, reviewcheck.ErrRefused):
		return nil, refused
	case err != nil:
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	// A review that waits for a decision keeps its command, so that it can be
	// shown to an approver.
	if !res.Approved && res.ReviewId != "" {
		if err := h.commands.Keep(ctx, res.ReviewId, req.GetCommand()); err != nil {
			event.WriteError(ctx, op, err, event.WithInfo("review_id", res.ReviewId))
			return nil, failed
		}
		// Once per review, and only when an approver can read its command.
		if res.Created && h.notifier != nil {
			h.notifier.ReviewRequested(res.ReviewId, res.ProjectId)
		}
	}
	msg := "guardrail review is waiting for a decision"
	switch {
	case res.Approved:
		msg = "guardrail review approval used"
	case res.ReviewId == "":
		msg = "no guardrail review approval covers the command"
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

// commandMatches reports whether command is one that guardrails can inspect and
// sum is its SHA-256.
func commandMatches(command, sum []byte) bool {
	if len(command) == 0 || len(command) > guardrails.MaxCommandLen || !utf8.Valid(command) {
		return false
	}
	got := sha256.Sum256(command)
	return bytes.Equal(got[:], sum)
}

// validRuleId reports whether id can name a rule in the store and the events.
func validRuleId(id string) bool {
	return id != "" && len(id) <= guardrails.MaxRuleIDLen &&
		!strings.ContainsFunc(id, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
