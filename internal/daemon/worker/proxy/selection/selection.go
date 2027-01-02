// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package selection decides which proxy handler must run a session, following
// the security decision on #411. It is fail closed: a session that no handler
// can run with every required feature enforced is refused. Every input comes
// from the controller, never from the client connection.
package selection

import (
	"errors"
	"net/url"
	"slices"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/types/known/anypb"
)

// Refusals. They carry no session content.
var (
	ErrEndpoint     = errors.New("selection: session endpoint is unusable")
	ErrNoInput      = errors.New("selection: the controller sent no session input")
	ErrUnknownInput = errors.New("selection: unknown or malformed session input")
	ErrMismatch     = errors.New("selection: session input and endpoint do not agree")
	ErrUnenforced   = errors.New("selection: no handler enforces a feature the session requires")
)

// Input is what the controller told the worker about one session.
type Input struct {
	// ProtocolContext is the session input. A session without one is refused.
	ProtocolContext *anypb.Any
	// Endpoint is the session endpoint URL.
	Endpoint string
	// RuleSets is the delivered masking and guardrail rule sets, nil when
	// none were delivered.
	RuleSets *services.SessionRuleSets
}

// Handler returns the registered handler that must run the session. It refuses
// whatever HandlerName refuses, and a name no handler is registered under.
func Handler(in Input) (proxy.Handler, error) {
	name, err := HandlerName(in)
	if err != nil {
		return nil, err
	}
	return proxy.LookupHandler(name)
}

// onlyKinds reports whether sets holds rule sets of the given kinds and nothing
// else, and at least one.
func onlyKinds(sets *services.SessionRuleSets, kinds ...services.SessionRuleSet_Kind) bool {
	for _, s := range sets.GetRuleSets() {
		if !slices.Contains(kinds, s.GetKind()) {
			return false
		}
	}
	return len(sets.GetRuleSets()) > 0
}

// HandlerName returns the name of the registered handler that must run the
// session. The ssh handler enforces rule sets, host key policy and
// recording; the last two travel inside the ssh session input. The http handler
// enforces masking rule sets and no other kind, and the postgres and mysql
// handlers masking and guardrail rule sets, the mssql and redis handlers
// guardrail rule sets only. The mongodb handler enforces none, so its sessions
// with rule sets are refused.
func HandlerName(in Input) (string, error) {
	u, err := url.Parse(in.Endpoint)
	if err != nil || u.Host == "" {
		return "", ErrEndpoint
	}

	var name, scheme string
	switch pc := in.ProtocolContext; {
	case pc == nil:
		// The controller sends an explicit input for every session, so a
		// missing one is never taken to mean a plain relay.
		return "", ErrNoInput
	case pc.MessageIs(&services.PlainRelaySessionInput{}):
		// An explicit plain relay. It enforces nothing, so it is only for the
		// target types that need nothing enforced. Host key policy and recording
		// travel inside the ssh session input, so the controller must send that
		// input whenever either is set.
		if pc.UnmarshalTo(&services.PlainRelaySessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		switch u.Scheme {
		case "tcp", "rdp", "ssh":
			name, scheme = proxy.TcpHandlerName, u.Scheme
		default:
			return "", ErrMismatch
		}
	case pc.MessageIs(&services.SshSessionInput{}):
		if pc.UnmarshalTo(&services.SshSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.SshHandlerName, "ssh"
	case pc.MessageIs(&services.SshRunbookSessionInput{}):
		if pc.UnmarshalTo(&services.SshRunbookSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.SshHandlerName, "ssh"
	case pc.MessageIs(&services.KubernetesSessionInput{}):
		if pc.UnmarshalTo(&services.KubernetesSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.KubernetesHandlerName, "kubernetes"
	case pc.MessageIs(&services.KubernetesInjectedSessionInput{}):
		if pc.UnmarshalTo(&services.KubernetesInjectedSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.KubernetesInjectedHandlerName, "kubernetes"
	case pc.MessageIs(&services.HttpSessionInput{}):
		if pc.UnmarshalTo(&services.HttpSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.HttpHandlerName, "http"
	case pc.MessageIs(&services.RdpSessionInput{}):
		if pc.UnmarshalTo(&services.RdpSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.RdpHandlerName, "rdp"
	case pc.MessageIs(&services.RdpRecordedSessionInput{}):
		if pc.UnmarshalTo(&services.RdpRecordedSessionInput{}) != nil {
			return "", ErrUnknownInput
		}
		name, scheme = proxy.RdpHandlerName, "rdp"
	case pc.MessageIs(&services.DatabaseSessionInput{}):
		in := &services.DatabaseSessionInput{}
		if pc.UnmarshalTo(in) != nil {
			return "", ErrUnknownInput
		}
		switch in.GetProtocol() {
		case proxy.PostgresHandlerName:
			name, scheme = proxy.PostgresHandlerName, "postgres"
		case proxy.MysqlHandlerName:
			name, scheme = proxy.MysqlHandlerName, "mysql"
		case proxy.MongodbHandlerName:
			name, scheme = proxy.MongodbHandlerName, "mongodb"
		case proxy.RedisHandlerName:
			name, scheme = proxy.RedisHandlerName, "redis"
		case proxy.MssqlHandlerName:
			name, scheme = proxy.MssqlHandlerName, "mssql"
		default:
			return "", ErrUnknownInput
		}
	default:
		return "", ErrUnknownInput
	}

	if u.Scheme != scheme {
		return "", ErrMismatch
	}
	var enforceable bool
	switch name {
	case proxy.SshHandlerName:
		enforceable = true
	case proxy.HttpHandlerName:
		enforceable = onlyKinds(in.RuleSets, services.SessionRuleSet_KIND_MASKING)
	case proxy.PostgresHandlerName, proxy.MysqlHandlerName:
		enforceable = onlyKinds(in.RuleSets, services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS)
	case proxy.MssqlHandlerName, proxy.RedisHandlerName:
		enforceable = onlyKinds(in.RuleSets, services.SessionRuleSet_KIND_GUARDRAILS)
	}
	if in.RuleSets != nil && !enforceable {
		return "", ErrUnenforced
	}
	return name, nil
}
