// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	stderrors "errors"
	"net/url"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targetmongodb "github.com/paktek123/hadd/internal/target/mongodb"
	targetmssql "github.com/paktek123/hadd/internal/target/mssql"
	targetmysql "github.com/paktek123/hadd/internal/target/mysql"
	targetpostgres "github.com/paktek123/hadd/internal/target/postgres"
	targetredis "github.com/paktek123/hadd/internal/target/redis"
	"github.com/paktek123/hadd/internal/target/tlstrust"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// databaseContext is what AuthorizeConnection reads and uses to build the
// session input of one database session.
type databaseContext struct {
	// credentials returns the worker credentials stored for the session when
	// it was authorized. Only injected application credentials are stored.
	credentials func(ctx context.Context, sessionId string) ([]session.Credential, error)
	// encrypt encrypts the injected credential to one worker.
	encrypt func(ctx context.Context, workerId string, c *pbs.DatabaseInjectedCredential) ([]byte, error)
}

// databaseContextFor builds the production databaseContext of one session.
func (ws *workerServiceServer) databaseContextFor(sess *session.Session) databaseContext {
	const op = "handlers.(workerServiceServer).databaseContextFor"
	unavailable := errors.E(context.Background(), errors.WithOp(op), errors.WithCode(errors.Internal), errors.WithMsg("database session state is unavailable"))
	return databaseContext{
		credentials: func(ctx context.Context, sessionId string) ([]session.Credential, error) {
			if ws.sessionRepoFn == nil {
				return nil, unavailable
			}
			repo, err := ws.sessionRepoFn()
			if err != nil {
				return nil, unavailable
			}
			return repo.ListSessionCredentials(ctx, sess.ProjectId, sessionId)
		},
		encrypt: func(ctx context.Context, workerId string, c *pbs.DatabaseInjectedCredential) ([]byte, error) {
			return ws.encryptToWorker(ctx, workerId, c, unavailable)
		},
	}
}

// newDatabaseProtocolContext returns the getProtocolContext hook of one
// database session. The server's address and TLS trust come from the
// stored session, as they were when it was authorized, and the credential from
// the session too, encrypted to the requesting worker. Every database session
// needs the CA certificate, the server name and one username and password
// credential, or it is refused. The caller gets one fixed text; the reason is
// logged.
func newDatabaseProtocolContext(sess *session.Session, src databaseContext) ProtocolContextFunc {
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
		const op = "handlers.newDatabaseProtocolContext"
		// reason is a fixed text of this function. No error of a repository,
		// an encryption or a parse is logged: it could carry secret values.
		refuse := func(reason string) (*anypb.Any, error) {
			event.WriteError(ctx, op, stderrors.New(reason),
				event.WithInfoMsg("refusing connection to database session", "session_id", req.GetSessionId(), "worker_id", req.GetWorkerId()))
			return nil, errors.New(ctx, errors.InvalidParameter, op, "database session input could not be built")
		}
		if sess == nil || req == nil || req.GetSessionId() == "" || req.GetSessionId() != sess.PublicId ||
			connectionId == "" || sess.TargetId == "" || src.credentials == nil || src.encrypt == nil || req.GetWorkerId() == "" {
			return refuse("the request does not match a session with a target")
		}
		protocol := target.SubtypeFromId(sess.TargetId)
		if protocol != targetpostgres.Subtype && protocol != targetmysql.Subtype && protocol != targetmongodb.Subtype && protocol != targetredis.Subtype && protocol != targetmssql.Subtype {
			return refuse("the session is not a database session")
		}
		u, err := url.Parse(sess.Endpoint)
		if err != nil || u.Scheme != protocol.String() || u.User != nil || u.Hostname() == "" || u.Port() == "" {
			return refuse("the session endpoint is not a valid database endpoint")
		}
		expiration := sess.ExpirationTime.GetTimestamp()
		if expiration == nil {
			return refuse("the session has no expiration time")
		}
		up := sess.DatabaseUpstream
		if up.CaCertificate == "" || tlstrust.ValidateCACertificate(ctx, up.CaCertificate) != nil {
			return refuse("the session has no valid CA certificate")
		}
		if up.TlsServerName == "" || tlstrust.ValidateTLSServerName(ctx, up.TlsServerName) != nil {
			return refuse("the session has no valid TLS server name")
		}

		stored, err := src.credentials(ctx, sess.PublicId)
		defer func() {
			for _, c := range stored {
				clear(c)
			}
		}()
		if err != nil {
			return refuse("the session credentials could not be read")
		}
		if len(stored) != 1 {
			return refuse("the session does not have exactly one injected credential")
		}
		basic, ok := httpInjectedCredential(stored[0])
		// A bearer token converts too, with no username or password.
		if !ok || basic.GetUsername() == "" || basic.GetPassword() == "" {
			return refuse("the injected credential is not a username and password")
		}
		defer proto.Reset(basic)
		plain := &pbs.DatabaseInjectedCredential{Username: basic.GetUsername(), Password: basic.GetPassword()}
		defer proto.Reset(plain)
		enc, err := src.encrypt(ctx, req.GetWorkerId(), plain)
		if err != nil || len(enc) == 0 {
			return refuse("the credential could not be encrypted to the worker")
		}
		// A short password can occur in ciphertext by chance.
		if len(plain.GetPassword()) >= 8 && bytes.Contains(enc, []byte(plain.GetPassword())) {
			return refuse("the encrypted credential contains the password")
		}

		pc, err := anypb.New(&pbs.DatabaseSessionInput{
			SessionId:          sess.PublicId,
			ConnectionId:       connectionId,
			TargetId:           sess.TargetId,
			Protocol:           protocol.String(),
			UpstreamAddress:    u.Host,
			UpstreamServerName: up.TlsServerName,
			UpstreamCaPem:      up.CaCertificate,
			Expiration:         timestamppb.New(expiration.AsTime()),
			InjectedCredential: enc,
		})
		if err != nil {
			return refuse("the session input could not be encoded")
		}
		return pc, nil
	}
}
