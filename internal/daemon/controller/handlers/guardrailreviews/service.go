// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailreviews serves the API of guardrail command reviews
// (docs/rfc/guardrails.md). Every request goes through reviewaccess.Service,
// which holds the access rules and audits views and decisions.
package guardrailreviews

import (
	"context"
	"errors"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/guardrailreviews"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/guardrails/reviewaccess"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Caller is the authenticated user of one request.
type Caller struct {
	UserId string
	// Allowed reports whether an explicit guardrail-review grant permits the
	// action on a review of the project (reviewId empty for the collection).
	Allowed func(projectId, reviewId string, a action.Type) bool
}

// Callers authenticates requests.
type Callers interface {
	Caller(ctx context.Context) (Caller, error)
}

// Config holds the dependencies of a Service. All are required.
type Config struct {
	Reader   db.Reader
	Reviews  reviewaccess.Reviews
	Commands reviewaccess.Commands
	Audit    reviewaccess.Emitter
	Callers  Callers
}

// Service implements pbs.GuardrailReviewServiceServer.
type Service struct {
	pbs.UnimplementedGuardrailReviewServiceServer
	c Config
}

var _ pbs.GuardrailReviewServiceServer = (*Service)(nil)

// New returns a Service.
func New(c Config) (*Service, error) {
	for _, v := range []any{c.Reader, c.Reviews, c.Commands, c.Audit, c.Callers} {
		if util.IsNil(v) {
			return nil, errors.New("guardrailreviews: a dependency is missing")
		}
	}
	return &Service{c: c}, nil
}

// Fixed messages. None holds request data or a command.
var (
	errForbidden   = status.Error(codes.PermissionDenied, "forbidden")
	errInternal    = status.Error(codes.Internal, "internal error")
	errNoCommand   = status.Error(codes.FailedPrecondition, "the command of this review cannot be shown, so it can only be denied")
	errNotAnalyzer = status.Error(codes.InvalidArgument, "run_even_if_blocked applies to reviews of analyzer rules only; nothing was approved")
	errMasked      = status.Error(codes.FailedPrecondition, "part of the command is masked, so this review can only be denied")
)

func apiErr(err error) error {
	switch {
	case errors.Is(err, reviewaccess.ErrForbidden):
		return errForbidden
	case errors.Is(err, reviewaccess.ErrNoCommand):
		return errNoCommand
	case errors.Is(err, reviewaccess.ErrMasked):
		return errMasked
	case errors.Is(err, reviewaccess.ErrNotAnalyzer):
		return errNotAnalyzer
	}
	return errInternal
}

type callerAuthorizer struct{ c Caller }

// Allowed implements reviewaccess.Authorizer for the user of the request only.
func (a callerAuthorizer) Allowed(_ context.Context, userId, projectId, reviewId string, t action.Type) bool {
	return userId == a.c.UserId && projectId != "" && a.c.Allowed(projectId, reviewId, t)
}

// access authenticates the request and applies the access rules to its user.
func (s *Service) access(ctx context.Context) (*reviewaccess.Service, string, error) {
	c, err := s.c.Callers.Caller(ctx)
	if err != nil || c.UserId == "" || c.Allowed == nil {
		return nil, "", status.Error(codes.Unauthenticated, "unauthenticated")
	}
	a, err := reviewaccess.New(s.c.Reader, s.c.Reviews, s.c.Commands, callerAuthorizer{c}, s.c.Audit)
	if err != nil {
		return nil, "", errInternal
	}
	return a, c.UserId, nil
}

func toPB(r reviewaccess.Review) *pb.GuardrailReview {
	return &pb.GuardrailReview{
		Id: r.ID, ScopeId: r.ProjectID, RuleId: r.RuleID, TargetId: r.TargetID,
		RequesterId: r.RequesterID, ExpireTime: timestamppb.New(r.ExpireTime),
	}
}

// GetGuardrailReview implements pbs.GuardrailReviewServiceServer.
func (s *Service) GetGuardrailReview(ctx context.Context, req *pbs.GetGuardrailReviewRequest) (*pbs.GetGuardrailReviewResponse, error) {
	a, userId, err := s.access(ctx)
	if err != nil {
		return nil, err
	}
	r, view, err := a.Get(ctx, userId, req.GetId())
	if err != nil {
		return nil, apiErr(err)
	}
	item := toPB(r)
	item.Command, item.CommandMasked = view.Text, view.Masked
	return &pbs.GetGuardrailReviewResponse{Item: item}, nil
}

// ListGuardrailReviews implements pbs.GuardrailReviewServiceServer.
func (s *Service) ListGuardrailReviews(ctx context.Context, req *pbs.ListGuardrailReviewsRequest) (*pbs.ListGuardrailReviewsResponse, error) {
	a, userId, err := s.access(ctx)
	if err != nil {
		return nil, err
	}
	found, err := a.List(ctx, userId, req.GetScopeId())
	if err != nil {
		return nil, apiErr(err)
	}
	out := &pbs.ListGuardrailReviewsResponse{}
	for _, r := range found {
		out.Items = append(out.Items, toPB(r))
	}
	return out, nil
}

func (s *Service) decide(ctx context.Context, id string, approve, evenIfBlocked bool) error {
	a, userId, err := s.access(ctx)
	if err != nil {
		return err
	}
	if evenIfBlocked {
		err = a.ApproveEvenIfBlocked(ctx, userId, id)
	} else {
		err = a.Decide(ctx, userId, id, approve)
	}
	if err != nil {
		return apiErr(err)
	}
	return nil
}

// ApproveGuardrailReview implements pbs.GuardrailReviewServiceServer.
func (s *Service) ApproveGuardrailReview(ctx context.Context, req *pbs.ApproveGuardrailReviewRequest) (*pbs.ApproveGuardrailReviewResponse, error) {
	if err := s.decide(ctx, req.GetId(), true, req.GetRunEvenIfBlocked()); err != nil {
		return nil, err
	}
	return &pbs.ApproveGuardrailReviewResponse{}, nil
}

// DenyGuardrailReview implements pbs.GuardrailReviewServiceServer.
func (s *Service) DenyGuardrailReview(ctx context.Context, req *pbs.DenyGuardrailReviewRequest) (*pbs.DenyGuardrailReviewResponse, error) {
	if err := s.decide(ctx, req.GetId(), false, false); err != nil {
		return nil, err
	}
	return &pbs.DenyGuardrailReviewResponse{}, nil
}
