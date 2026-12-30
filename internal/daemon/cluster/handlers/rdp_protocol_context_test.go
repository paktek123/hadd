// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRdpProtocolContext(t *testing.T) {
	t.Parallel()
	ca := fakeKubeCA(t)
	good := func() *session.Session {
		sess := httpSession("")
		sess.Endpoint = "rdp://win.internal:3389"
		sess.TargetId = "trdp_1234567890"
		sess.RdpUpstream = session.RdpUpstream{CaCertificate: ca, TlsServerName: "win.example.com", InjectsCredential: true}
		return sess
	}
	with := func(change func(*session.Session)) *session.Session {
		s := good()
		change(s)
		return s
	}
	password := httpPasswordCredential(t)
	domain := httpStoredCredential(t, &pbs.Credential{Credential: &pbs.Credential_UsernamePasswordDomain{
		UsernamePasswordDomain: &pbs.UsernamePasswordDomain{Username: "admin", Password: httpPassword, Domain: "CORP"},
	}})
	bearer := httpStoredCredential(t, &pbs.Credential{Credential: &pbs.Credential_BearerToken{
		BearerToken: &pbs.BearerToken{Token: "canary-token"},
	}})

	var sealed *pbs.RdpInjectedCredential
	source := func(creds ...session.Credential) rdpContext {
		return rdpContext{
			recorded: func(context.Context, string) (bool, error) { return false, nil },
			credentials: func(context.Context, string) ([]session.Credential, error) {
				out := make([]session.Credential, 0, len(creds))
				for _, c := range creds {
					out = append(out, append(session.Credential(nil), c...))
				}
				return out, nil
			},
			encrypt: func(_ context.Context, workerId string, c *pbs.RdpInjectedCredential) ([]byte, error) {
				assert.Equal(t, "w_1234567890", workerId)
				sealed = proto.Clone(c).(*pbs.RdpInjectedCredential)
				return []byte("sealed"), nil
			},
		}
	}
	recordedInputs := 0
	input := func(sess *session.Session, src rdpContext, workerId string) (*pbs.RdpSessionInput, bool, error) {
		req := &pbs.AuthorizeConnectionRequest{SessionId: sess.PublicId, WorkerId: workerId}
		relayed := false
		relay := plainRelayFallback(noProtocolContext)
		pc, err := newRdpProtocolContext(sess, src, relay)(context.Background(), nil, nil, nil, req, nil, httpConnection, nil)
		if err != nil {
			assert.Nil(t, pc)
			return nil, false, err
		}
		if pc.MessageIs(&pbs.PlainRelaySessionInput{}) {
			relayed = true
			return nil, relayed, nil
		}
		in := &pbs.RdpSessionInput{}
		if pc.MessageIs(&pbs.RdpRecordedSessionInput{}) {
			recorded := &pbs.RdpRecordedSessionInput{}
			require.NoError(t, pc.UnmarshalTo(recorded))
			recordedInputs++
			return recorded.GetSession(), relayed, nil
		}
		require.NoError(t, pc.UnmarshalTo(in))
		return in, relayed, nil
	}

	for name, tc := range map[string]struct {
		cred   session.Credential
		domain string
	}{
		"username and password": {cred: password},
		"with a domain":         {cred: domain, domain: "CORP"},
	} {
		sess := good()
		in, relayed, err := input(sess, source(tc.cred), "w_1234567890")
		require.NoError(t, err, name)
		assert.False(t, relayed, name)
		assert.Equal(t, sess.PublicId, in.GetSessionId())
		assert.Equal(t, httpConnection, in.GetConnectionId())
		assert.Equal(t, sess.TargetId, in.GetTargetId())
		assert.Equal(t, "win.internal:3389", in.GetUpstreamAddress())
		assert.Equal(t, "win.example.com", in.GetUpstreamServerName())
		assert.Equal(t, ca, in.GetUpstreamCaPem())
		assert.Equal(t, sess.ExpirationTime.GetTimestamp().AsTime(), in.GetExpiration().AsTime())
		assert.Equal(t, []byte("sealed"), in.GetInjectedCredential())
		assert.Equal(t, httpPassword, sealed.GetPassword(), name)
		assert.Equal(t, tc.domain, sealed.GetDomain(), name)
	}

	require.Zero(t, recordedInputs)

	// A target that records gets the message only a recording worker knows.
	recording := source(password)
	recording.recorded = func(_ context.Context, targetId string) (bool, error) {
		assert.Equal(t, "trdp_1234567890", targetId)
		return true, nil
	}
	in, relayed, err := input(good(), recording, "w_1234567890")
	require.NoError(t, err)
	assert.False(t, relayed)
	assert.Equal(t, 1, recordedInputs)
	assert.Equal(t, []byte("sealed"), in.GetInjectedCredential())

	// It is never relayed, and a setting that can not be read refuses.
	brokeredRecording := source()
	brokeredRecording.recorded = recording.recorded
	_, _, err = input(with(func(s *session.Session) { s.RdpUpstream = session.RdpUpstream{} }), brokeredRecording, "w_1234567890")
	assert.Error(t, err)
	for _, creds := range [][]session.Credential{nil, {password}} {
		unreadable := source(creds...)
		unreadable.recorded = func(context.Context, string) (bool, error) { return false, errors.New("read") }
		_, _, err = input(good(), unreadable, "w_1234567890")
		assert.Error(t, err)
	}
	noSetting := source(password)
	noSetting.recorded = nil
	_, _, err = input(good(), noSetting, "w_1234567890")
	assert.Error(t, err)

	// Brokered sessions are relayed as before, whatever the target's trust.
	_, relayed, err = input(with(func(s *session.Session) { s.RdpUpstream = session.RdpUpstream{} }), source(), "w_1234567890")
	require.NoError(t, err)
	assert.True(t, relayed)

	failingRead := source(password)
	failingRead.credentials = func(context.Context, string) ([]session.Credential, error) { return nil, errors.New("read") }
	failingSeal := source(password)
	failingSeal.encrypt = func(context.Context, string, *pbs.RdpInjectedCredential) ([]byte, error) {
		return nil, errors.New("seal")
	}
	leakingSeal := source(password)
	leakingSeal.encrypt = func(_ context.Context, _ string, c *pbs.RdpInjectedCredential) ([]byte, error) {
		return proto.Marshal(c)
	}
	for name, tc := range map[string]struct {
		sess   *session.Session
		src    rdpContext
		worker string
	}{
		"no CA":          {sess: with(func(s *session.Session) { s.RdpUpstream.CaCertificate = "" })},
		"invalid CA":     {sess: with(func(s *session.Session) { s.RdpUpstream.CaCertificate = "not a certificate" })},
		"no server name": {sess: with(func(s *session.Session) { s.RdpUpstream.TlsServerName = "" })},
		"another scheme": {sess: with(func(s *session.Session) { s.Endpoint = "tcp://win.internal:3389" })},
		"no port":        {sess: with(func(s *session.Session) { s.Endpoint = "rdp://win.internal" })},
		"not rdp":        {sess: with(func(s *session.Session) { s.TargetId = "ttcp_1234567890" })},
		"no expiration":  {sess: with(func(s *session.Session) { s.ExpirationTime = nil })},
		"no credential":  {sess: good(), src: source()},
		"stored despite snapshot": {
			sess: with(func(s *session.Session) { s.RdpUpstream = session.RdpUpstream{} }),
		},
		"bearer token":       {sess: good(), src: source(bearer)},
		"two credentials":    {sess: good(), src: source(password, password)},
		"not a credential":   {sess: good(), src: source(session.Credential("junk"))},
		"unreadable":         {sess: good(), src: failingRead},
		"cannot encrypt":     {sess: good(), src: failingSeal},
		"password in cipher": {sess: good(), src: leakingSeal},
		"no worker id":       {sess: good(), worker: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.src.credentials == nil {
				tc.src = source(password)
			}
			worker := "w_1234567890"
			if tc.worker == "none" {
				worker = ""
			}
			in, relayed, err := input(tc.sess, tc.src, worker)
			require.Error(t, err)
			assert.Nil(t, in)
			assert.False(t, relayed, "a refused session is not relayed")
			assert.NotContains(t, err.Error(), httpPassword)
		})
	}
}
