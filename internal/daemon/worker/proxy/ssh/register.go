// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"net"
	"slices"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/masking"
	"google.golang.org/protobuf/types/known/anypb"
)

func init() {
	if err := proxy.RegisterHandler(proxy.SshHandlerName, handleProxy); err != nil {
		panic(err)
	}
}

// InputDecoder turns the handler argument of a session into the plain values
// HandleSession needs. The proto message that carries them is SshSessionInput
// (see DecodeSessionInput); until a decoder is installed every session is
// refused.
type InputDecoder func(ctx context.Context, df proxy.DecryptFn, pb *anypb.Any) (SessionConfig, []HandleOption, error)

// newSessionReporter builds the reporter of a session whose input names none.
// Tests replace it.
var newSessionReporter = NewEventReporter

// decodeInput is the installed decoder. The default refuses everything: with
// no decoder there is no host key policy, so nothing may be relayed.
var decodeInput InputDecoder = func(ctx context.Context, _ proxy.DecryptFn, _ *anypb.Any) (SessionConfig, []HandleOption, error) {
	const op = "ssh.defaultDecoder"
	return SessionConfig{}, nil, errors.New(ctx, errors.InvalidParameter, op, "ssh sessions are not yet supported: no session input decoder")
}

// handleProxy adapts the worker proxy Handler contract to HandleSession. It
// refuses the session, before any byte is relayed, when the session input is
// missing, undecodable, or carries no upstream host key policy. The target
// address comes from the decoded (authorized) input, never from the client.
// The target is reached only through the ProxyDialer, so the session takes the
// worker route; the host key policy still authenticates whatever answers.
func handleProxy(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, _ proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
	const op = "ssh.handleProxy"
	if conn == nil {
		return nil, errors.New(controlCtx, errors.InvalidParameter, op, "conn is nil")
	}
	refuse := func(err error) (proxy.ProxyConnFn, error) {
		_ = conn.Close()
		return nil, err
	}
	switch {
	case connId == "":
		return refuse(errors.New(controlCtx, errors.InvalidParameter, op, "connection id is empty"))
	case pb == nil:
		return refuse(errors.New(controlCtx, errors.InvalidParameter, op, "missing ssh session input"))
	}
	decoderMu.RLock()
	decode := decodeInput
	decoderMu.RUnlock()
	cfg, opts, err := decode(controlCtx, df, pb)
	if err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("ssh session input unusable"), errors.WithCode(errors.InvalidParameter)))
	}
	if len(cfg.HostKeys.PinnedKeys) == 0 && len(cfg.HostKeys.HostCAs) == 0 {
		return refuse(errors.New(controlCtx, errors.InvalidParameter, op, "empty upstream host key policy"))
	}
	if cfg.Authorization.ConnectionId != connId {
		return refuse(errors.New(controlCtx, errors.InvalidParameter, op, "authorization does not match connection"))
	}
	opts = slices.Clone(opts)
	po := proxy.GetOpts(popts...)
	// The key whose public half the client was told to pin.
	if po.WithSshClientHostKey != nil {
		cfg.ClientHostKey = po.WithSshClientHostKey
	}
	if err := applySessionRuleSets(controlCtx, &cfg, po.WithSessionRuleSets, po.WithSessionPrincipalId); err != nil {
		return refuse(err)
	}
	// A recorded session is always masked with the built-in detectors, even
	// with no rule set (docs/rfc/data-masking.md). Without the audit emitter or
	// the principal it is refused, by maskingOptions and the audit aggregator
	// (maskingwire.go).
	if cfg.RecordingEnabled && cfg.Masking == nil {
		cfg.Masking = &MaskingInput{
			PrincipalID: po.WithSessionPrincipalId,
			Session:     masking.SessionInfo{TargetID: cfg.TargetId},
		}
	}
	if cfg.RecordingEnabled {
		// Fail closed: a session that must be recorded is never relayed
		// without a recording factory.
		f := installedRecordingFactory()
		if f == nil {
			return refuse(errors.New(controlCtx, errors.InvalidParameter, op, "recording is required but no recording factory is installed"))
		}
		// Before the target is connected to below: Wrap runs only after that.
		if c, ok := f.(storageChecker); ok {
			if err := c.checkStorage(controlCtx, cfg.Authorization.SessionId); err != nil {
				return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("recording unavailable"), errors.WithCode(errors.InvalidParameter)))
			}
		}
		opts = append(opts, WithRecordingFactory(f), WithRecordingRequired())
		// Only a recorded session can be observed (docs/rfc/live-sessions.md),
		// so no other session is ever offered to observers.
		if po.WithObservers != nil {
			opts = append(opts, WithObservers(po.WithObservers))
		}
	}
	if po.WithModerated {
		opts = append(opts, WithModerated())
	}
	if cfg.Guardrails != nil {
		// Fail closed: a session that guardrails apply to is never relayed
		// unless the rules compile and the audit emitter is installed.
		gopts, err := guardrailOptions(controlCtx, cfg)
		if err != nil {
			return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("guardrails are required but unavailable"), errors.WithCode(errors.InvalidParameter)))
		}
		opts = append(opts, gopts...)
		opts = append(opts, withSessionBlockCount(cfg.Authorization.Expiry))
	}
	if cfg.Analyzer != nil {
		// Fail closed: a session the analyzer applies to is never relayed
		// without a model and an audit sink.
		ao, err := analyzerOption(controlCtx, cfg)
		if err != nil {
			return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("the statement analyzer is required but unavailable"), errors.WithCode(errors.InvalidParameter)))
		}
		opts = append(opts, ao)
	}
	if cfg.Masking != nil {
		// Fail closed: a session that must be masked is never relayed unless
		// the effective policy compiles and the audit emitter is installed.
		mo, err := maskingOptions(controlCtx, cfg)
		if err != nil {
			return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("masking is required but unavailable"), errors.WithCode(errors.InvalidParameter)))
		}
		opts = append(opts, mo...)
	}
	// Host key failures and refusals are security events: always report them.
	if cfg.Reporter == nil {
		cfg.Reporter = newSessionReporter()
	}
	if pd == nil {
		return refuse(errors.New(controlCtx, errors.InvalidParameter, op, "proxy dialer is nil"))
	}
	upstream, err := pd.Dial(controlCtx)
	if err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("dialing target")))
	}
	opts = append(opts, withUpstreamConn(upstream))
	return func() {
		// HandleSession may refuse before it uses the upstream connection.
		defer upstream.Close()
		// HandleSession validates again, closes conn and reports refusals.
		_ = HandleSession(dataCtx, conn, cfg, opts...)
	}, nil
}
