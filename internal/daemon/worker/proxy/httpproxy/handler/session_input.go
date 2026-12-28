// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"context"
	"errors"
	"net"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/upstream"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	maxIdLength         = 256
	maxAddressLength    = 512
	maxCaLength         = 65536
	maxCredentialLength = 65536
)

func invalid(msg string) (Config, error) {
	return Config{}, errors.New("http session input: " + msg)
}

// DecodeSessionInput maps an HttpSessionInput to a Config without its Dial and
// Audit functions. It refuses a missing, wrongly typed or incomplete message and
// a credential it can not decrypt. Errors are fixed reasons and never carry
// credential material.
func DecodeSessionInput(ctx context.Context, df proxy.DecryptFn, pb *anypb.Any) (Config, error) {
	in := &services.HttpSessionInput{}
	switch {
	case pb == nil:
		return invalid("missing")
	case !pb.MessageIs(in):
		return invalid("wrong type")
	case pb.UnmarshalTo(in) != nil:
		return invalid("undecodable")
	}
	for _, s := range []string{in.GetSessionId(), in.GetConnectionId(), in.GetTargetId()} {
		if s == "" || len(s) > maxIdLength {
			return invalid("an id is missing or too large")
		}
	}
	host, port, err := net.SplitHostPort(in.GetUpstreamAddress())
	switch {
	case len(in.GetUpstreamAddress()) > maxAddressLength || err != nil || host == "" || port == "":
		return invalid("the upstream address must be host:port")
	case in.GetUpstreamScheme() != "https" && in.GetUpstreamScheme() != "http":
		return invalid("the upstream scheme must be https or http")
	case len(in.GetUpstreamServerName()) > maxAddressLength || len(in.GetUpstreamCaPem()) > maxCaLength:
		return invalid("a TLS setting is too large")
	case in.GetExpiration() == nil || !in.GetExpiration().IsValid():
		return invalid("no valid expiration")
	}

	cfg := Config{
		SessionId:    in.GetSessionId(),
		ConnectionId: in.GetConnectionId(),
		TargetId:     in.GetTargetId(),
		Expiration:   in.GetExpiration().AsTime(),
		Upstream: upstream.Config{
			Scheme:     in.GetUpstreamScheme(),
			Address:    in.GetUpstreamAddress(),
			ServerName: in.GetUpstreamServerName(),
			CA:         []byte(in.GetUpstreamCaPem()),
		},
	}
	enc := in.GetInjectedCredential()
	if len(enc) == 0 {
		return cfg, nil
	}
	if len(enc) > maxCredentialLength || df == nil {
		return invalid("the injected credential can not be decrypted")
	}
	plain := &services.HttpInjectedCredential{}
	defer proto.Reset(plain)
	if df(ctx, enc, plain) != nil {
		return invalid("the injected credential can not be decrypted")
	}
	// upstream.New checks that it is one kind and complete.
	cfg.Upstream.Credential = &upstream.Credential{
		Username: plain.GetUsername(),
		Password: plain.GetPassword(),
		Token:    plain.GetToken(),
	}
	return cfg, nil
}
