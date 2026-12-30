// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	sshhandler "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/ssh"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"google.golang.org/protobuf/types/known/anypb"
)

// SshFeatures says whether an ssh target needs the host key policy enforced.
// The zero value is SshFeaturesUnknown, which is treated as enabled.
type SshFeatures int

const (
	// SshFeaturesUnknown means the state could not be determined; it is
	// treated as enabled (fail closed).
	SshFeaturesUnknown SshFeatures = iota
	// SshFeaturesEnabled means credential injection or recording is on.
	SshFeaturesEnabled
	// SshFeaturesDisabled means neither injection nor recording is on.
	SshFeaturesDisabled
)

// SshTargetInfo is the stored state of an ssh target for a session. It is read
// only from the target, never from the request.
type SshTargetInfo struct {
	TargetId         string
	UpstreamAddress  string // host:port
	Features         SshFeatures
	RecordingEnabled bool
	// InjectionRequired is true when the target has a credential source that
	// is not brokered, so the session input must carry the credential.
	InjectionRequired bool
	PinnedHostKeys    []string
	HostCAs           []string
	Expiration        time.Time
}

// SshTargetLookup returns the stored ssh target state for a session id.
type SshTargetLookup interface {
	LookupSshTarget(ctx context.Context, sessionId string) (SshTargetInfo, error)
}

// SshProtocolContextFunc has the shape of getProtocolContext.
type SshProtocolContextFunc func(
	context.Context,
	*session.Repository,
	*server.Repository,
	common.WorkerAuthRepoStorageFactory,
	*pbs.AuthorizeConnectionRequest,
	[]string,
	string,
	intglobals.ControllerExtension,
) (*anypb.Any, error)

// NewSshProtocolContext builds a getProtocolContext hook for ssh targets from
// a lookup of the stored target.
//
// Behaviour: a target whose injection and recording state is explicitly off,
// whose recording flag is off and which has no host key policy gets the
// explicit plain-relay input. The worker relays such a session as plain tcp,
// so anything it must enforce has to be reflected here. Rule sets are
// delivered apart from this hook; the worker refuses them together with a
// plain relay. Any other state, including unknown or a lookup error, requires
// a valid host key policy: an empty or invalid policy refuses with a fixed,
// id-free error. The policy, address and expiration come only from the lookup;
// the connection id is the one the controller just created.
//
// A target with injected credential sources, and a session with a stored
// injected credential, get that credential encrypted to the requesting worker.
// It is refused unless there is exactly one, it is a kind that can be injected,
// it can be encrypted and the worker says it supports injection: such a session is never relayed without it.
func NewSshProtocolContext(lookup SshTargetLookup, injection ...sshInjection) SshProtocolContextFunc {
	return func(
		ctx context.Context,
		_ *session.Repository,
		_ *server.Repository,
		_ common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		_ []string,
		connectionId string,
		_ intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.NewSshProtocolContext"
		refuse := func() (*anypb.Any, error) {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "ssh session input could not be built")
		}
		if lookup == nil || req == nil || req.GetSessionId() == "" {
			return refuse()
		}
		info, err := lookup.LookupSshTarget(ctx, req.GetSessionId())
		if err != nil {
			return refuse()
		}
		var stored []session.Credential
		defer func() {
			for _, c := range stored {
				clear(c)
			}
		}()
		var inj sshInjection
		if len(injection) == 1 {
			inj = injection[0]
		}
		if inj.credentials != nil {
			if stored, err = inj.credentials(ctx, req.GetSessionId()); err != nil {
				return refuse()
			}
		}
		var credential *sshhandler.InjectedCredentialArgs
		var encrypt func(context.Context, []byte) ([]byte, error)
		if info.InjectionRequired || len(stored) > 0 {
			workerId := req.GetWorkerId()
			// An older worker would ignore the credential field: refuse it.
			if len(stored) != 1 || inj.encrypt == nil || workerId == "" || !req.GetSshCredentialInjectionSupported() {
				return refuse()
			}
			if credential, err = sshInjectedArgs(stored[0]); err != nil {
				return refuse()
			}
			encrypt = func(ctx context.Context, plaintext []byte) ([]byte, error) {
				return inj.encrypt(ctx, workerId, plaintext)
			}
		}
		// Only a session with an injected credential can be recorded. This also
		// refuses a worker too old to take one, which would relay the session
		// without recording it.
		if info.RecordingEnabled && credential == nil {
			return refuse()
		}
		if credential == nil && info.Features == SshFeaturesDisabled && !info.RecordingEnabled &&
			len(info.PinnedHostKeys) == 0 && len(info.HostCAs) == 0 {
			pc, err := newPlainRelayInput(req.GetSessionId(), connectionId)
			if err != nil {
				return refuse()
			}
			return pc, nil
		}
		pc, err := sshhandler.BuildSessionInput(ctx, sshhandler.SessionInputArgs{
			SessionId:        req.GetSessionId(),
			ConnectionId:     connectionId,
			TargetId:         info.TargetId,
			UpstreamAddress:  info.UpstreamAddress,
			PinnedHostKeys:   info.PinnedHostKeys,
			HostCAs:          info.HostCAs,
			RecordingEnabled: info.RecordingEnabled,
			Expiration:       info.Expiration,

			InjectedCredential: credential,
			Encrypt:            encrypt,
		})
		if err != nil {
			return refuse()
		}
		return pc, nil
	}
}
