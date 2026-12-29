// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package dispatch_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/hostkey"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/approval"
	"github.com/paktek123/hadd/internal/runbook/dispatch"
	"github.com/paktek123/hadd/internal/runbook/run"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	sha    = "0123456789abcdef0123456789abcdef01234567"
	script = "echo \"$RB_SVC\""
	canary = "CANARY-value-5d1c"
)

func fixture(t *testing.T) (*source.FakeFetcher, dispatch.Request) {
	t.Helper()
	d := runbook.Definition{
		Name: "restart-svc", Interpreter: runbook.InterpreterPosixSh,
		Selector:   runbook.TargetSelector{TargetIDs: []string{"tssh_1"}},
		Parameters: []runbook.Parameter{{Name: "SVC", Type: runbook.TypeString, Regex: "[A-Za-z0-9_.-]+", Required: true}},
		Script:     []byte(script),
	}
	params := map[string]string{"SVC": canary}
	pin, err := source.NewPin(sha, d.Script)
	require.NoError(t, err)
	c, err := runbook.Compile(d)
	require.NoError(t, err)
	vals, err := c.Validate(params)
	require.NoError(t, err)
	approved, err := approval.Bind(d, pin, approval.Subject{RequesterID: "u_1", TargetID: "tssh_1", SessionID: "s_1", Params: vals})
	require.NoError(t, err)

	key, err := hostkey.Generate(context.Background())
	require.NoError(t, err)
	f := &source.FakeFetcher{}
	f.Add(sha, "rb/restart.sh", []byte(script))
	d.Script = nil
	return f, dispatch.Request{
		ApprovalID: "rbap_1234567890",
		Run: run.Request{
			Def: d, RepoURL: "https://example.invalid/repo.git", Path: "rb/restart.sh", SHA: sha,
			Limits: source.Limits{AllowUncountedTree: true}, Params: params, Approved: approved,
			RunbookID: "rb_1", PrincipalID: "u_1", TargetID: "tssh_1", SessionID: "s_1",
		},
		Session: &services.SshSessionInput{
			SessionId: "s_1", ConnectionId: "sc_1", TargetId: "tssh_1", UpstreamAddress: "10.0.0.5:22",
			PinnedHostKeys: []string{key.AuthorizedKey}, Expiration: timestamppb.New(time.Now().Add(time.Hour)),
		},
	}
}

// seal stands in for encryption to the worker: it keeps the plaintext and hands
// out a marker.
type seal struct{ plain proto.Message }

func (s *seal) encrypt(_ context.Context, m proto.Message) ([]byte, error) {
	s.plain = proto.Clone(m)
	return []byte("sealed"), nil
}

func (s *seal) decrypt(_ context.Context, b []byte, to proto.Message) error {
	if string(b) != "sealed" {
		return errors.New("not sealed")
	}
	proto.Merge(to, s.plain)
	return nil
}

func TestSessionInput(t *testing.T) {
	ctx := context.Background()
	f, req := fixture(t)
	s := &seal{}
	pc, prep, err := dispatch.SessionInput(ctx, f, s.encrypt, req)
	require.NoError(t, err)
	assert.Equal(t, sha, prep.Pin.SHA)
	assert.NotContains(t, pc.String(), canary, "the parameters leave only encrypted")
	assert.NotContains(t, pc.String(), script)

	inv := s.plain.(*services.SshRunbookInvocation)
	assert.Equal(t, []byte(script), inv.Script)
	assert.Equal(t, []string{"RB_SVC=" + canary}, inv.Env)

	// The worker accepts what the controller builds.
	cfg, _, err := ssh.DecodeSessionInput(ctx, s.decrypt, pc)
	require.NoError(t, err)
	require.NotNil(t, cfg.Runbook)
	assert.Equal(t, "rbap_1234567890", cfg.Runbook.ApprovalId())
}

func TestSessionInput_Refuses(t *testing.T) {
	ctx := context.Background()
	tests := map[string]func(*source.FakeFetcher, *dispatch.Request){
		"changed script":    func(f *source.FakeFetcher, _ *dispatch.Request) { f.Add(sha, "rb/restart.sh", []byte("id")) },
		"changed value":     func(_ *source.FakeFetcher, r *dispatch.Request) { r.Run.Params = map[string]string{"SVC": "other"} },
		"another requester": func(_ *source.FakeFetcher, r *dispatch.Request) { r.Run.PrincipalID = "u_2" },
		"fetch failure":     func(f *source.FakeFetcher, _ *dispatch.Request) { f.Err = errors.New(canary) },
		"no approval id":    func(_ *source.FakeFetcher, r *dispatch.Request) { r.ApprovalID = "" },
		"another session":   func(_ *source.FakeFetcher, r *dispatch.Request) { r.Session.SessionId = "s_2" },
		"another target":    func(_ *source.FakeFetcher, r *dispatch.Request) { r.Session.TargetId = "tssh_2" },
		"no session input":  func(_ *source.FakeFetcher, r *dispatch.Request) { r.Session = nil },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			f, req := fixture(t)
			change(f, &req)
			pc, _, err := dispatch.SessionInput(ctx, f, (&seal{}).encrypt, req)
			require.Error(t, err)
			assert.Nil(t, pc)
			assert.NotContains(t, err.Error(), canary)
		})
	}

	f, req := fixture(t)
	for name, enc := range map[string]dispatch.Encrypt{
		"no encrypter":   nil,
		"failing":        func(context.Context, proto.Message) ([]byte, error) { return nil, errors.New(canary) },
		"nothing sealed": func(context.Context, proto.Message) ([]byte, error) { return nil, nil },
	} {
		pc, _, err := dispatch.SessionInput(ctx, f, enc, req)
		require.Error(t, err, name)
		assert.Nil(t, pc, name)
		assert.NotContains(t, err.Error(), canary, name)
	}
}
