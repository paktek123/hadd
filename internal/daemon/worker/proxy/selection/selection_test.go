// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package selection

import (
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func pack(t *testing.T, m proto.Message) *anypb.Any {
	t.Helper()
	a, err := anypb.New(m)
	require.NoError(t, err)
	return a
}

func TestHandlerName(t *testing.T) {
	ssh := pack(t, &services.SshSessionInput{})
	kube := pack(t, &services.KubernetesSessionInput{})
	other := pack(t, &emptypb.Empty{})
	garbled := &anypb.Any{TypeUrl: ssh.TypeUrl, Value: []byte{0xff}}
	rules := &services.SessionRuleSets{}

	tests := []struct {
		name     string
		pc       *anypb.Any
		endpoint string
		rules    *services.SessionRuleSets
		want     string
		err      error
	}{
		{"no input tcp", nil, "tcp://h:1", nil, proxy.TcpHandlerName, nil},
		{"ssh input", ssh, "ssh://h:22", nil, proxy.SshHandlerName, nil},
		{"ssh input with rules", ssh, "ssh://h:22", rules, proxy.SshHandlerName, nil},
		{"kubernetes input", kube, "kubernetes://h:6443", nil, proxy.KubernetesHandlerName, nil},
		{"unknown input", other, "tcp://h:1", nil, "", ErrUnknownInput},
		{"garbled input", garbled, "ssh://h:22", nil, "", ErrUnknownInput},
		{"empty input", &anypb.Any{}, "tcp://h:1", nil, "", ErrUnknownInput},
		{"ssh without input", nil, "ssh://h:22", nil, "", ErrMismatch},
		{"kubernetes without input", nil, "kubernetes://h:6443", nil, "", ErrMismatch},
		{"ssh input tcp endpoint", ssh, "tcp://h:22", nil, "", ErrMismatch},
		{"kubernetes input ssh endpoint", kube, "ssh://h:22", nil, "", ErrMismatch},
		{"rules with tcp", nil, "tcp://h:1", rules, "", ErrUnenforced},
		{"rules with kubernetes", kube, "kubernetes://h:6443", rules, "", ErrUnenforced},
		{"empty endpoint", nil, "", nil, "", ErrEndpoint},
		{"endpoint without host", nil, "tcp:", nil, "", ErrEndpoint},
		{"unparsable endpoint", nil, "://", nil, "", ErrEndpoint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := HandlerName(Input{ProtocolContext: tt.pc, Endpoint: tt.endpoint, RuleSets: tt.rules})
			assert.ErrorIs(t, err, tt.err)
			assert.Equal(t, tt.want, got)
		})
	}
}
