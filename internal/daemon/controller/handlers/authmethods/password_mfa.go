// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods

import (
	"context"
	stderrors "errors"
	"io"
	"strings"
	"time"

	pba "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/authtokens"
	"github.com/paktek123/hadd/internal/auth/mfa/challenge"
	"github.com/paktek123/hadd/internal/auth/mfa/mfastore"
	"github.com/paktek123/hadd/internal/auth/password"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/libs/crypto"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
)

// mfaCommand finishes the login of an account with a second factor.
const mfaCommand = "mfa"

// errUnauthenticated is the one answer for a wrong password, a wrong or used
// code or challenge, and a locked factor.
func errUnauthenticated() error {
	return handlers.ApiErrorWithCodeAndMessage(codes.Unauthenticated, "Unable to authenticate.")
}

// secondFactors returns the store of the password accounts' second factors.
func secondFactors(ctx context.Context, pwRepo *password.Repository) (*mfastore.Repository, error) {
	r, w, k := pwRepo.Storage()
	return mfastore.NewRepository(ctx, r, w, k)
}

// challengeKey derives the key challenges of the auth method are authenticated
// with. Every controller derives the same one.
func (s Service) challengeKey(ctx context.Context, scopeId, authMethodId string) ([]byte, error) {
	const op = "authmethods.(Service).challengeKey"
	wrapper, err := s.kms.GetWrapper(ctx, scopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op, errors.WithMsg("unable to get database wrapper"))
	}
	reader, err := crypto.NewDerivedReader(ctx, wrapper, 32, []byte(authMethodId), []byte("mfa-challenge:"+scopeId))
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, errors.New(ctx, errors.GenKey, op, "unable to derive the challenge key")
	}
	return key, nil
}

// mfaChallenge is the answer to a correct password for an account with a second
// factor: a challenge and no token.
func (s Service) mfaChallenge(ctx context.Context, req *pbs.AuthenticateRequest, scopeId, accountId string) (*pbs.AuthenticateResponse, error) {
	const op = "authmethods.(Service).mfaChallenge"
	key, err := s.challengeKey(ctx, scopeId, req.GetAuthMethodId())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	token, err := challenge.Issue(key, req.GetAuthMethodId(), accountId, time.Now())
	if err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "unable to issue a challenge")
	}
	attrs, err := structpb.NewStruct(map[string]any{"mfa_required": true, "challenge": token})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	tokenType := req.GetType()
	if tokenType == "" {
		tokenType = req.GetTokenType()
	}
	return &pbs.AuthenticateResponse{
		Command: req.GetCommand(),
		Type:    tokenType,
		Attrs:   &pbs.AuthenticateResponse_Attributes{Attributes: attrs},
	}, nil
}

// authenticateMfa exchanges a challenge and a code, or a recovery code, for an
// auth token.
func (s Service) authenticateMfa(ctx context.Context, req *pbs.AuthenticateRequest, authResults *auth.VerifyResults) (*pbs.AuthenticateResponse, error) {
	tok, err := s.completeMfa(ctx, authResults.Scope.GetId(), req.GetAuthMethodId(), req.GetPasswordLoginAttributes())
	if err != nil {
		return nil, err
	}
	return s.convertToAuthenticateResponse(ctx, req, authResults, tok)
}

func (s Service) completeMfa(ctx context.Context, scopeId, authMethodId string, attrs *pbs.PasswordLoginAttributes) (*pba.AuthToken, error) {
	const op = "authmethods.(Service).completeMfa"
	key, err := s.challengeKey(ctx, scopeId, authMethodId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	claims, err := challenge.Verify(key, attrs.GetChallenge(), authMethodId, time.Now())
	if err != nil {
		return nil, errUnauthenticated()
	}
	pwRepo, err := s.pwRepoFn()
	if err != nil {
		return nil, err
	}
	var acct *password.Account
	if acct, err = pwRepo.LookupAccount(ctx, claims.AccountId); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if acct == nil || acct.GetAuthMethodId() != authMethodId {
		return nil, errUnauthenticated()
	}
	factors, err := secondFactors(ctx, pwRepo)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}

	if code := attrs.GetCode(); code != "" {
		err = factors.VerifyCode(ctx, claims.AccountId, strings.TrimSpace(code))
	} else {
		err = factors.UseRecoveryCode(ctx, claims.AccountId, attrs.GetRecoveryCode())
	}
	// The challenge is used up only by a right answer, so a mistyped code can
	// be tried again; wrong answers are counted per account.
	if err == nil {
		err = factors.UseChallenge(ctx, claims.AccountId, attrs.GetChallenge(), time.Unix(claims.ExpiresAt, 0))
	}
	switch {
	case stderrors.Is(err, mfastore.ErrInvalidCode):
		if werr := event.WriteObservation(ctx, op, event.WithDetails("mfa_verification_failed_account_id", claims.AccountId)); werr != nil {
			return nil, errors.Wrap(ctx, werr, op, errors.WithMsg("unable to write observation event"))
		}
		return nil, errUnauthenticated()
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	tok, err := s.issuePwToken(ctx, claims.AccountId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	// The token is not handed out unless the verification is on record.
	if err := factors.RecordTokenVerification(ctx, tok.GetId()); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return tok, nil
}
