// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	stderrors "errors"
	"fmt"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/auth/mfa/stepup"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/perms"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// mfaMaxAgeField is the API name of a target's second factor requirement.
const mfaMaxAgeField = "mfa_max_age_seconds"

// setMfaMaxAge puts the second factor requirement of the target on its API form.
func (s Service) setMfaMaxAge(ctx context.Context, fields *perms.OutputFields, targetId string, item *pb.Target) error {
	if !fields.Has(mfaMaxAgeField) {
		return nil
	}
	ages, err := s.mfaMaxAges(ctx, targetId)
	if err != nil {
		return err
	}
	if age, ok := ages[targetId]; ok {
		item.MfaMaxAgeSeconds = wrapperspb.UInt32(age)
	}
	return nil
}

func (s Service) mfaMaxAges(ctx context.Context, targetIds ...string) (map[string]uint32, error) {
	repo, err := s.repoFn()
	if err != nil {
		return nil, err
	}
	return repo.MfaMaxAges(ctx, targetIds...)
}

// mfaMaxAgeError returns why the requested requirement cannot be set, or "".
func mfaMaxAgeError(v *wrapperspb.UInt32Value) string {
	if max := uint32(stepup.MaxAge.Seconds()); v.GetValue() > max {
		return fmt.Sprintf("This must be at most %d seconds.", max)
	}
	return ""
}

// requireStepUp refuses the request when the target needs a second factor that
// the auth token does not carry.
func (s Service) requireStepUp(ctx context.Context, targetId, authTokenId string) error {
	repo, err := s.repoFn()
	if err != nil {
		return err
	}
	err = repo.CheckStepUp(ctx, targetId, authTokenId)
	if stderrors.Is(err, stepup.ErrRequired) {
		return handlers.ApiErrorWithCodeAndMessage(codes.PermissionDenied,
			"This target needs a recent second factor. Sign in again with your password and code.")
	}
	return err
}
