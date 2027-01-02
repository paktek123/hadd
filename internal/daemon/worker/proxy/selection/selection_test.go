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
	book := pack(t, &services.SshRunbookSessionInput{})
	kube := pack(t, &services.KubernetesSessionInput{})
	web := pack(t, &services.HttpSessionInput{})
	injected := pack(t, &services.KubernetesInjectedSessionInput{})
	other := pack(t, &emptypb.Empty{})
	garbled := &anypb.Any{TypeUrl: ssh.TypeUrl, Value: []byte{0xff}}
	rules := &services.SessionRuleSets{}
	set := func(k services.SessionRuleSet_Kind) *services.SessionRuleSet {
		return &services.SessionRuleSet{Kind: k}
	}
	maskRules := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{set(services.SessionRuleSet_KIND_MASKING)}}
	guardRules := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{
		set(services.SessionRuleSet_KIND_MASKING), set(services.SessionRuleSet_KIND_GUARDRAILS),
	}}
	plain := pack(t, &services.PlainRelaySessionInput{})
	pg := pack(t, &services.DatabaseSessionInput{Protocol: "postgres"})
	my := pack(t, &services.DatabaseSessionInput{Protocol: "mysql"})
	mongo := pack(t, &services.DatabaseSessionInput{Protocol: "mongodb"})
	redis := pack(t, &services.DatabaseSessionInput{Protocol: "redis"})
	ms := pack(t, &services.DatabaseSessionInput{Protocol: "mssql"})
	oracle := pack(t, &services.DatabaseSessionInput{Protocol: "oracle"})

	tests := []struct {
		name     string
		pc       *anypb.Any
		endpoint string
		rules    *services.SessionRuleSets
		want     string
		err      error
	}{
		{"no input tcp", nil, "tcp://h:1", nil, "", ErrNoInput},
		{"ssh input", ssh, "ssh://h:22", nil, proxy.SshHandlerName, nil},
		{"kubernetes injected input", injected, "kubernetes://h:443", nil, proxy.KubernetesInjectedHandlerName, nil},
		{"kubernetes injected input tcp endpoint", injected, "tcp://h:443", nil, "", ErrMismatch},
		{"kubernetes injected input with rules", injected, "kubernetes://h:443", maskRules, "", ErrUnenforced},
		{"runbook input", book, "ssh://h:22", nil, proxy.SshHandlerName, nil},
		{"runbook input tcp endpoint", book, "tcp://h:22", nil, "", ErrMismatch},
		{"ssh input with rules", ssh, "ssh://h:22", rules, proxy.SshHandlerName, nil},
		{"kubernetes input", kube, "kubernetes://h:6443", nil, proxy.KubernetesHandlerName, nil},
		{"http input", web, "http://h:443", nil, proxy.HttpHandlerName, nil},
		{"http input for another endpoint", web, "ssh://h:22", nil, "", ErrMismatch},
		{"rdp input", pack(t, &services.RdpSessionInput{}), "rdp://h:3389", nil, proxy.RdpHandlerName, nil},
		{"recorded rdp input", pack(t, &services.RdpRecordedSessionInput{}), "rdp://h:3389", nil, proxy.RdpHandlerName, nil},
		{"recorded rdp input with rules", pack(t, &services.RdpRecordedSessionInput{}), "rdp://h:3389", rules, "", ErrUnenforced},
		{"rdp input tcp endpoint", pack(t, &services.RdpSessionInput{}), "tcp://h:3389", nil, "", ErrMismatch},
		{"rdp input with rules", pack(t, &services.RdpSessionInput{}), "rdp://h:3389", rules, "", ErrUnenforced},
		{"postgres input", pg, "postgres://h:5432", nil, proxy.PostgresHandlerName, nil},
		{"mysql input", my, "mysql://h:3306", nil, proxy.MysqlHandlerName, nil},
		{"mongodb input", mongo, "mongodb://h:27017", nil, proxy.MongodbHandlerName, nil},
		{"mongodb input with rules", mongo, "mongodb://h:27017", maskRules, "", ErrUnenforced},
		{"redis input with guardrail rules", redis, "redis://h:6379", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{set(services.SessionRuleSet_KIND_GUARDRAILS)}}, proxy.RedisHandlerName, nil},
		{"redis input with masking rules", redis, "redis://h:6379", maskRules, "", ErrUnenforced},
		{"mssql input", ms, "mssql://h:1433", nil, proxy.MssqlHandlerName, nil},
		{"mssql input with rules", ms, "mssql://h:1433", maskRules, "", ErrUnenforced},
		{"mssql input with guardrail rules", ms, "mssql://h:1433", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{set(services.SessionRuleSet_KIND_GUARDRAILS)}}, proxy.MssqlHandlerName, nil},
		{"mssql input with masking and guardrail rules", ms, "mssql://h:1433", guardRules, "", ErrUnenforced},
		{"mssql input mysql endpoint", ms, "mysql://h:1433", nil, "", ErrMismatch},
		{"postgres input mysql endpoint", pg, "mysql://h:3306", nil, "", ErrMismatch},
		{"mysql input tcp endpoint", my, "tcp://h:3306", nil, "", ErrMismatch},
		{"redis input", redis, "redis://h:6379", nil, proxy.RedisHandlerName, nil},
		{"redis input with rules", redis, "redis://h:6379", rules, "", ErrUnenforced},
		{"redis input tcp endpoint", redis, "tcp://h:6379", nil, "", ErrMismatch},
		{"unknown database protocol", oracle, "postgres://h:5432", nil, "", ErrUnknownInput},
		{"database input with rules", pg, "postgres://h:5432", rules, "", ErrUnenforced},
		{"postgres without input", nil, "postgres://h:5432", nil, "", ErrNoInput},
		{"unknown input", other, "tcp://h:1", nil, "", ErrUnknownInput},
		{"garbled input", garbled, "ssh://h:22", nil, "", ErrUnknownInput},
		{"empty input", &anypb.Any{}, "tcp://h:1", nil, "", ErrUnknownInput},
		{"no input rdp", nil, "rdp://h:3389", nil, "", ErrNoInput},
		{"no input ssh", nil, "ssh://h:22", nil, "", ErrNoInput},
		{"no input ssh with rules", nil, "ssh://h:22", rules, "", ErrNoInput},
		{"no input rdp with rules", nil, "rdp://h:3389", rules, "", ErrNoInput},
		{"no input unknown scheme", nil, "http://h:80", nil, "", ErrNoInput},
		{"plain relay unknown scheme", plain, "http://h:80", nil, "", ErrMismatch},
		{"ssh input rdp endpoint", ssh, "rdp://h:3389", nil, "", ErrMismatch},
		{"kubernetes without input", nil, "kubernetes://h:6443", nil, "", ErrNoInput},
		{"ssh input tcp endpoint", ssh, "tcp://h:22", nil, "", ErrMismatch},
		{"kubernetes input ssh endpoint", kube, "ssh://h:22", nil, "", ErrMismatch},
		{"http input with masking rules", web, "http://h:443", maskRules, proxy.HttpHandlerName, nil},
		{"http input with guardrail rules", web, "http://h:443", guardRules, "", ErrUnenforced},
		{"http input with an empty rule message", web, "http://h:443", rules, "", ErrUnenforced},
		{"database input with masking rules", pg, "postgres://h:5432", maskRules, proxy.PostgresHandlerName, nil},
		{"database input with guardrail rules", pg, "postgres://h:5432", guardRules, proxy.PostgresHandlerName, nil},
		{"mysql input with guardrail rules", my, "mysql://h:3306", guardRules, proxy.MysqlHandlerName, nil},
		{"database input with analyzer rules", pg, "postgres://h:5432", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{set(services.SessionRuleSet_KIND_ANALYZER)}}, "", ErrUnenforced},
		{"rules with tcp", plain, "tcp://h:1", rules, "", ErrUnenforced},
		{"rules with kubernetes", kube, "kubernetes://h:6443", rules, "", ErrUnenforced},
		{"plain relay tcp", plain, "tcp://h:1", nil, proxy.TcpHandlerName, nil},
		{"plain relay rdp", plain, "rdp://h:3389", nil, proxy.TcpHandlerName, nil},
		{"plain relay ssh", plain, "ssh://h:22", nil, proxy.TcpHandlerName, nil},
		{"plain relay kubernetes", plain, "kubernetes://h:6443", nil, "", ErrMismatch},
		{"plain relay with rules", plain, "ssh://h:22", rules, "", ErrUnenforced},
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

// A session with rule sets is never run by the tcp handler, and a required
// handler that is not registered is refused.
func TestHandler(t *testing.T) {
	plain := pack(t, &services.PlainRelaySessionInput{})
	_, err := Handler(Input{ProtocolContext: plain, Endpoint: "tcp://h:1", RuleSets: &services.SessionRuleSets{}})
	assert.ErrorIs(t, err, ErrUnenforced)

	// Nothing registers a handler in this package's tests.
	_, err = Handler(Input{ProtocolContext: plain, Endpoint: "tcp://h:1"})
	assert.ErrorIs(t, err, proxy.ErrUnknownProtocol)
}
