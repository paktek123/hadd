// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package dispatch builds the ssh session input that carries one approved
// runbook run to the assigned worker (docs/rfc/runbooks.md).
//
// The controller calls it when it authorizes the connection of a session with an
// approved run. No API can request a run yet, so runbooks cannot be run. It
// uses up no approval, emits no event and limits no connection. A caller must do
// all three: consume the approval once, audit the start and the finish of the
// run, and give the session no connection but the one of the run.
package dispatch

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook/run"
	"github.com/paktek123/hadd/internal/runbook/sessiongate"
	"github.com/paktek123/hadd/internal/runbook/source"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// Errors returned by SessionInput, apart from those of run.Prepare. None
// contains a parameter value or script text.
var (
	ErrSession = errors.New("dispatch: the run does not belong to this session")
	ErrEncrypt = errors.New("dispatch: the invocation could not be encrypted")
)

// Encrypt encrypts a message to the worker the session is assigned to, in the
// form that worker's decrypt function reads.
type Encrypt func(context.Context, proto.Message) ([]byte, error)

// Request is one run to send.
type Request struct {
	// ApprovalID is the approval req.Approved comes from.
	ApprovalID string
	// Run describes the run. Its SessionID and TargetID must be those of
	// Session.
	Run run.Request
	// Session is the input of the ssh session the run goes through.
	Session *services.SshSessionInput
}

// SessionInput fetches and verifies the pinned script again, renders the
// invocation and returns the worker handler argument of the session, with the
// invocation encrypted. On any failure it returns no input, and the caller must
// refuse the connection rather than send req.Session, which would give the
// client an ordinary session.
func SessionInput(ctx context.Context, fetcher source.Fetcher, encrypt Encrypt, req Request) (*anypb.Any, run.Prepared, error) {
	fail := func(err error) (*anypb.Any, run.Prepared, error) { return nil, run.Prepared{}, err }
	if encrypt == nil || req.Session == nil || req.Run.SessionID == "" ||
		req.Session.GetSessionId() != req.Run.SessionID || req.Session.GetTargetId() != req.Run.TargetID {
		return fail(ErrSession)
	}
	prep, err := run.Prepare(ctx, fetcher, req.Run)
	if err != nil {
		return fail(err)
	}
	inv := prep.Rendered.Invocation
	// Refuse here what the worker would refuse.
	if _, err := sessiongate.New(req.ApprovalID, inv); err != nil {
		return fail(err)
	}
	enc, err := encrypt(ctx, &services.SshRunbookInvocation{
		SessionId:  req.Run.SessionID,
		ApprovalId: req.ApprovalID,
		Script:     inv.Script,
		Env:        inv.Env,
	})
	if err != nil || len(enc) == 0 {
		return fail(ErrEncrypt) // the encrypter's error is not propagated
	}
	out, err := anypb.New(&services.SshRunbookSessionInput{Session: req.Session, Invocation: enc})
	if err != nil {
		return fail(ErrEncrypt)
	}
	return out, prep, nil
}
