// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target/tlstrust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDatabaseProtocolContext(t *testing.T) {
	t.Parallel()
	ca := fakeKubeCA(t)
	require.NoError(t, tlstrust.ValidateCACertificate(context.Background(), ca))
	databaseSession := func(scheme, targetId string) *session.Session {
		sess := httpSession("")
		sess.Endpoint = scheme + "://db.internal:5432"
		sess.TargetId = targetId
		sess.DatabaseUpstream = session.DatabaseUpstream{CaCertificate: ca, TlsServerName: "db.example.com"}
		return sess
	}
	source := func(creds ...session.Credential) databaseContext {
		return databaseContext{
			credentials: func(context.Context, string) ([]session.Credential, error) {
				out := make([]session.Credential, 0, len(creds))
				for _, c := range creds {
					out = append(out, append(session.Credential(nil), c...))
				}
				return out, nil
			},
			encrypt: func(_ context.Context, workerId string, c *pbs.DatabaseInjectedCredential) ([]byte, error) {
				assert.Equal(t, "w_1234567890", workerId)
				assert.NotEmpty(t, c.GetUsername())
				assert.Equal(t, httpPassword, c.GetPassword())
				return []byte("sealed"), nil
			},
		}
	}
	input := func(sess *session.Session, src databaseContext, workerId string) (*pbs.DatabaseSessionInput, error) {
		req := &pbs.AuthorizeConnectionRequest{SessionId: sess.PublicId, WorkerId: workerId}
		pc, err := newDatabaseProtocolContext(sess, src)(context.Background(), nil, nil, nil, req, nil, httpConnection, nil)
		if err != nil {
			assert.Nil(t, pc)
			return nil, err
		}
		in := &pbs.DatabaseSessionInput{}
		require.NoError(t, pc.UnmarshalTo(in))
		return in, nil
	}

	for protocol, targetId := range map[string]string{"postgres": "tpg_1234567890", "mysql": "tmy_1234567890", "mssql": "tms_1234567890"} {
		t.Run(protocol, func(t *testing.T) {
			sess := databaseSession(protocol, targetId)
			in, err := input(sess, source(httpPasswordCredential(t)), "w_1234567890")
			require.NoError(t, err)
			assert.Equal(t, sess.PublicId, in.GetSessionId())
			assert.Equal(t, httpConnection, in.GetConnectionId())
			assert.Equal(t, targetId, in.GetTargetId())
			assert.Equal(t, protocol, in.GetProtocol())
			assert.Equal(t, "db.internal:5432", in.GetUpstreamAddress())
			assert.Equal(t, "db.example.com", in.GetUpstreamServerName())
			assert.Equal(t, ca, in.GetUpstreamCaPem())
			assert.Equal(t, sess.ExpirationTime.GetTimestamp().AsTime(), in.GetExpiration().AsTime())
			assert.Equal(t, []byte("sealed"), in.GetInjectedCredential())
		})
	}

	password := httpPasswordCredential(t)
	bearer := httpStoredCredential(t, &pbs.Credential{Credential: &pbs.Credential_BearerToken{
		BearerToken: &pbs.BearerToken{Token: "canary-token"},
	}})
	failingRead := source(password)
	failingRead.credentials = func(context.Context, string) ([]session.Credential, error) { return nil, errors.New("read") }
	failingSeal := source(password)
	failingSeal.encrypt = func(context.Context, string, *pbs.DatabaseInjectedCredential) ([]byte, error) {
		return nil, errors.New("seal")
	}
	leakingSeal := source(password)
	leakingSeal.encrypt = func(_ context.Context, _ string, c *pbs.DatabaseInjectedCredential) ([]byte, error) {
		return proto.Marshal(c)
	}
	good := func() *session.Session { return databaseSession("postgres", "tpg_1234567890") }
	with := func(change func(*session.Session)) *session.Session {
		s := good()
		change(s)
		return s
	}
	for name, tc := range map[string]struct {
		sess   *session.Session
		src    databaseContext
		worker string
	}{
		"no CA":                 {sess: with(func(s *session.Session) { s.DatabaseUpstream.CaCertificate = "" })},
		"invalid CA":            {sess: with(func(s *session.Session) { s.DatabaseUpstream.CaCertificate = "not a certificate" })},
		"no server name":        {sess: with(func(s *session.Session) { s.DatabaseUpstream.TlsServerName = "" })},
		"another scheme":        {sess: with(func(s *session.Session) { s.Endpoint = "tcp://db.internal:5432" })},
		"no port":               {sess: with(func(s *session.Session) { s.Endpoint = "postgres://db.internal" })},
		"not a database target": {sess: with(func(s *session.Session) { s.TargetId = "ttcp_1234567890" })},
		"no expiration":         {sess: with(func(s *session.Session) { s.ExpirationTime = nil })},
		"no credential":         {sess: good(), src: source()},
		"bearer token":          {sess: good(), src: source(bearer)},
		"two credentials":       {sess: good(), src: source(password, password)},
		"not a credential":      {sess: good(), src: source(session.Credential("junk"))},
		"unreadable":            {sess: good(), src: failingRead},
		"cannot encrypt":        {sess: good(), src: failingSeal},
		"password in cipher":    {sess: good(), src: leakingSeal},
		"no worker id":          {sess: good(), worker: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.src.credentials == nil {
				tc.src = source(password)
			}
			worker := "w_1234567890"
			if tc.worker == "none" {
				worker = ""
			}
			in, err := input(tc.sess, tc.src, worker)
			require.Error(t, err)
			assert.Nil(t, in)
			assert.NotContains(t, err.Error(), httpPassword)
		})
	}
}
