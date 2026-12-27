// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accounts

import (
	"context"
	"encoding/base32"
	stderrors "errors"
	"net/url"
	"strings"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth/mfa/mfastore"
	"github.com/paktek123/hadd/internal/auth/password"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
)

// ownerFactors lets a user manage the second factor of the account they are
// logged in with, after they enter its password again. Nobody else can,
// whatever their grants.
func (s Service) ownerFactors(ctx context.Context, id, pw string) (*mfastore.Repository, *password.Account, error) {
	const op = "accounts.(Service).ownerFactors"
	bad := map[string]string{}
	if globals.ResourceInfoFromPrefix(id).Subtype != password.Subtype {
		bad[globals.IdField] = "Must be the id of a password account."
	}
	if pw == "" {
		bad["password"] = "This is a required field."
	}
	if len(bad) > 0 {
		return nil, nil, handlers.InvalidArgumentErrorf("Error in provided request.", bad)
	}
	_, authResults := s.parentAndAuthResult(ctx, id, action.ChangePassword, false)
	if authResults.Error != nil {
		return nil, nil, authResults.Error
	}
	if own := authResults.UserData.Account.Id; own == nil || *own != id {
		return nil, nil, handlers.ForbiddenError()
	}
	repo, err := s.pwRepoFn()
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	acct, err := repo.LookupAccount(ctx, id)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	if acct == nil {
		return nil, nil, handlers.NotFoundError()
	}
	verified, err := repo.Authenticate(ctx, authResults.Scope.GetId(), acct.GetAuthMethodId(), acct.GetLoginName(), pw)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	if verified == nil || verified.GetPublicId() != id {
		return nil, nil, errRefusedFactor()
	}
	r, w, k := repo.Storage()
	factors, err := mfastore.NewRepository(ctx, r, w, k)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	return factors, acct, nil
}

// errRefusedFactor is the one answer for a wrong password or code and a locked
// factor.
func errRefusedFactor() error {
	return handlers.ApiErrorWithCodeAndMessage(codes.PermissionDenied, "The password or code was not accepted.")
}

func alreadyEnrolled() error {
	return handlers.InvalidArgumentErrorf("Error in provided request.",
		map[string]string{globals.IdField: "A second factor is already enrolled. Remove it first."})
}

// StartMfaEnrolment implements the interface pbs.AccountServiceServer.
func (s Service) StartMfaEnrolment(ctx context.Context, req *pbs.StartMfaEnrolmentRequest) (*pbs.StartMfaEnrolmentResponse, error) {
	const op = "accounts.(Service).StartMfaEnrolment"
	factors, acct, err := s.ownerFactors(ctx, req.GetId(), req.GetPassword())
	if err != nil {
		return nil, err
	}
	raw, err := factors.StartEnrolment(ctx, acct.GetPublicId())
	switch {
	case stderrors.Is(err, mfastore.ErrAlreadyEnrolled):
		return nil, alreadyEnrolled()
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	u := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/hadd:" + strings.ReplaceAll(acct.GetLoginName(), ":", "_"),
		RawQuery: url.Values{"secret": {secret}, "issuer": {"hadd"}}.Encode(),
	}
	return &pbs.StartMfaEnrolmentResponse{Secret: secret, Url: u.String()}, nil
}

// ConfirmMfaEnrolment implements the interface pbs.AccountServiceServer.
func (s Service) ConfirmMfaEnrolment(ctx context.Context, req *pbs.ConfirmMfaEnrolmentRequest) (*pbs.ConfirmMfaEnrolmentResponse, error) {
	const op = "accounts.(Service).ConfirmMfaEnrolment"
	factors, acct, err := s.ownerFactors(ctx, req.GetId(), req.GetPassword())
	if err != nil {
		return nil, err
	}
	codes, err := factors.Confirm(ctx, acct.GetPublicId(), strings.TrimSpace(req.GetCode()))
	switch {
	case stderrors.Is(err, mfastore.ErrInvalidCode):
		return nil, errRefusedFactor()
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return &pbs.ConfirmMfaEnrolmentResponse{RecoveryCodes: codes}, nil
}

// RemoveMfa implements the interface pbs.AccountServiceServer.
func (s Service) RemoveMfa(ctx context.Context, req *pbs.RemoveMfaRequest) (*pbs.RemoveMfaResponse, error) {
	const op = "accounts.(Service).RemoveMfa"
	code := strings.TrimSpace(req.GetCode())
	if (code == "") == (req.GetRecoveryCode() == "") {
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{"code": "Exactly one of code and recovery_code is required."})
	}
	factors, acct, err := s.ownerFactors(ctx, req.GetId(), req.GetPassword())
	if err != nil {
		return nil, err
	}
	if code != "" {
		err = factors.VerifyCode(ctx, acct.GetPublicId(), code)
	} else {
		err = factors.UseRecoveryCode(ctx, acct.GetPublicId(), req.GetRecoveryCode())
	}
	switch {
	case stderrors.Is(err, mfastore.ErrInvalidCode):
		return nil, errRefusedFactor()
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	if _, err := factors.Remove(ctx, acct.GetPublicId()); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return &pbs.RemoveMfaResponse{}, nil
}

// ResetMfa implements the interface pbs.AccountServiceServer. It is for a user
// who has lost their second factor: the caller needs a grant that names
// reset-mfa, and no code.
func (s Service) ResetMfa(ctx context.Context, req *pbs.ResetMfaRequest) (*pbs.ResetMfaResponse, error) {
	const op = "accounts.(Service).ResetMfa"
	id := req.GetId()
	if globals.ResourceInfoFromPrefix(id).Subtype != password.Subtype {
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{globals.IdField: "Must be the id of a password account."})
	}
	_, authResults := s.parentAndAuthResult(ctx, id, action.ResetMfa, false)
	if authResults.Error != nil {
		return nil, authResults.Error
	}
	repo, err := s.pwRepoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	r, w, k := repo.Storage()
	factors, err := mfastore.NewRepository(ctx, r, w, k)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	removed, err := factors.Remove(ctx, id)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if removed {
		if err := event.WriteObservation(ctx, op, event.WithDetails("mfa_reset_account_id", id, "mfa_reset_by_user_id", authResults.UserId)); err != nil {
			return nil, errors.Wrap(ctx, err, op, errors.WithMsg("unable to write observation event"))
		}
	}
	return &pbs.ResetMfaResponse{}, nil
}
