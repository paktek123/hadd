// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	stderrors "errors"
	"fmt"
	"strings"
	"testing"
	"time"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

type fakeSshLookup struct {
	info SshTargetInfo
	err  error
	got  string
}

func (f *fakeSshLookup) LookupSshTarget(_ context.Context, sid string) (SshTargetInfo, error) {
	f.got = sid
	return f.info, f.err
}

func fakeHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spk, err := gossh.NewPublicKey(pub)
	require.NoError(t, err)
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(spk)))
}

func validSshInfo(t *testing.T) SshTargetInfo {
	return SshTargetInfo{
		TargetId: "tssh_1234567890", UpstreamAddress: "10.0.0.1:22",
		Features:       SshFeaturesEnabled,
		PinnedHostKeys: []string{fakeHostKey(t)}, Expiration: time.Now().Add(time.Hour),
	}
}

func callSshHook(t *testing.T, l SshTargetLookup, req *pbs.AuthorizeConnectionRequest) (*pbs.SshSessionInput, error) {
	t.Helper()
	pc, err := NewSshProtocolContext(l)(context.Background(), nil, nil, nil, req, nil, "sc_1234567890", nil)
	if err != nil || pc == nil {
		return nil, err
	}
	if pc.MessageIs(&pbs.PlainRelaySessionInput{}) {
		return nil, nil
	}
	in := &pbs.SshSessionInput{}
	require.NoError(t, pc.UnmarshalTo(in))
	return in, nil
}

func TestNewSshProtocolContext(t *testing.T) {
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"}

	t.Run("stored policy is encoded and the connection id is the one just created", func(t *testing.T) {
		l := &fakeSshLookup{info: validSshInfo(t)}
		in, err := callSshHook(t, l, req)
		require.NoError(t, err)
		require.NotNil(t, in)
		assert.Equal(t, "s_1234567890", l.got)
		assert.Equal(t, "s_1234567890", in.GetSessionId())
		assert.Equal(t, "sc_1234567890", in.GetConnectionId())
		assert.Equal(t, l.info.PinnedHostKeys, in.GetPinnedHostKeys())
		assert.False(t, in.GetRecordingEnabled())
	})
	t.Run("policy comes from the lookup, not the request", func(t *testing.T) {
		l := &fakeSshLookup{info: validSshInfo(t)}
		in, err := callSshHook(t, l, &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"})
		require.NoError(t, err)
		assert.Equal(t, l.info.PinnedHostKeys, in.GetPinnedHostKeys())
	})
	// Only a session with an injected credential can be recorded, and a worker
	// too old to take one would relay it unrecorded. The worker here says it
	// takes one, but the session has none.
	t.Run("recording without an injected credential is refused", func(t *testing.T) {
		info := validSshInfo(t)
		info.RecordingEnabled = true
		for _, supported := range []bool{false, true} {
			_, err := callSshHook(t, &fakeSshLookup{info: info}, &pbs.AuthorizeConnectionRequest{
				SessionId: "s_1234567890", WorkerId: "w_1234567890", SshCredentialInjectionSupported: supported,
			})
			require.Error(t, err)
		}
	})
	t.Run("features explicitly off get no ssh input", func(t *testing.T) {
		info := validSshInfo(t)
		info.Features = SshFeaturesDisabled
		info.RecordingEnabled = false
		info.PinnedHostKeys = nil
		in, err := callSshHook(t, &fakeSshLookup{info: info}, req)
		require.NoError(t, err)
		assert.Nil(t, in)
	})
	// The worker relays a session with no input as plain tcp, so a host key
	// policy alone must produce one.
	t.Run("a host key policy alone sends an input", func(t *testing.T) {
		info := validSshInfo(t)
		info.Features = SshFeaturesDisabled
		info.RecordingEnabled = false
		in, err := callSshHook(t, &fakeSshLookup{info: info}, req)
		require.NoError(t, err)
		require.NotNil(t, in)
		assert.Equal(t, info.PinnedHostKeys, in.GetPinnedHostKeys())
	})
	const canary = "ssh-ed25519 CANARYKEYMATERIAL"
	for name, mod := range map[string]func(*SshTargetInfo){
		"empty policy":      func(i *SshTargetInfo) { i.PinnedHostKeys = nil },
		"invalid policy":    func(i *SshTargetInfo) { i.PinnedHostKeys = []string{canary} },
		"unknown features":  func(i *SshTargetInfo) { i.Features = SshFeaturesUnknown; i.PinnedHostKeys = nil },
		"missing target id": func(i *SshTargetInfo) { i.TargetId = "" },
		"features off but recording on": func(i *SshTargetInfo) {
			i.Features, i.RecordingEnabled, i.PinnedHostKeys = SshFeaturesDisabled, true, nil
		},
	} {
		t.Run("refuses: "+name, func(t *testing.T) {
			info := validSshInfo(t)
			mod(&info)
			_, err := callSshHook(t, &fakeSshLookup{info: info}, req)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "CANARY")
			assert.NotContains(t, err.Error(), "ssh-ed25519")
		})
	}
	t.Run("refuses on lookup error, nil lookup, missing session id", func(t *testing.T) {
		_, err := callSshHook(t, &fakeSshLookup{err: stderrors.New("boom ssh-ed25519 SECRET")}, req)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "SECRET")
		_, err = callSshHook(t, nil, req)
		require.Error(t, err)
		_, err = callSshHook(t, &fakeSshLookup{info: validSshInfo(t)}, &pbs.AuthorizeConnectionRequest{})
		require.Error(t, err)
	})
}

// An ssh input is sent whenever injection, recording or a host key policy is
// set; the explicit plain-relay input only when none is (security decision on
// the handler selection order).
func TestNewSshProtocolContext_plainRelayInvariant(t *testing.T) {
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"}
	for _, injection := range []bool{false, true} {
		for _, recording := range []bool{false, true} {
			for _, policy := range []bool{false, true} {
				name := fmt.Sprintf("injection=%t recording=%t policy=%t", injection, recording, policy)
				info := validSshInfo(t)
				info.Features = SshFeaturesDisabled
				if injection {
					info.Features = SshFeaturesEnabled
				}
				info.RecordingEnabled = recording
				if !policy {
					info.PinnedHostKeys = nil
				}
				pc, err := NewSshProtocolContext(&fakeSshLookup{info: info})(context.Background(), nil, nil, nil, req, nil, "sc_1234567890", nil)
				if !injection && !recording && !policy {
					require.NoError(t, err, name)
					plain := &pbs.PlainRelaySessionInput{}
					require.NoError(t, pc.UnmarshalTo(plain), name)
					assert.Equal(t, "s_1234567890", plain.GetSessionId(), name)
					assert.Equal(t, "sc_1234567890", plain.GetConnectionId(), name)
					continue
				}
				// Recording without an injected credential is refused, and
				// this lookup has no credential to give.
				if !policy || recording {
					require.Error(t, err, name)
					assert.Nil(t, pc, name)
					continue
				}
				require.NoError(t, err, name)
				require.NotNil(t, pc, name)
				assert.True(t, pc.MessageIs(&pbs.SshSessionInput{}), name)
			}
		}
	}
}
