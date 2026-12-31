// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	stderrors "errors"
	"net/url"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targethttp "github.com/paktek123/hadd/internal/target/http"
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

// httpContext is what AuthorizeConnection reads and uses to build the session
// input of one http session. All of it comes from the controller's own state.
type httpContext struct {
	// credentials returns the worker credentials stored for the session when
	// it was authorized. Only injected application credentials are stored.
	credentials func(ctx context.Context, sessionId string) ([]session.Credential, error)
	// encrypt encrypts the injected credential to one worker.
	encrypt func(ctx context.Context, workerId string, c *pbs.HttpInjectedCredential) ([]byte, error)
}

// httpContextFor builds the production httpContext of one session. What can not
// be read refuses the session.
func (ws *workerServiceServer) httpContextFor(sess *session.Session) httpContext {
	const op = "handlers.(workerServiceServer).httpContextFor"
	unavailable := errors.E(context.Background(), errors.WithOp(op), errors.WithCode(errors.Internal), errors.WithMsg("http session state is unavailable"))
	return httpContext{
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
		encrypt: func(ctx context.Context, workerId string, c *pbs.HttpInjectedCredential) ([]byte, error) {
			return ws.encryptToWorker(ctx, workerId, c, unavailable)
		},
	}
}

// encryptToWorker encrypts a message to one worker. Any missing state is the
// given error.
func (ws *workerServiceServer) encryptToWorker(ctx context.Context, workerId string, m proto.Message, unavailable error) ([]byte, error) {
	if ws.workerAuthRepoFn == nil {
		return nil, unavailable
	}
	repo, err := ws.workerAuthRepoFn()
	if err != nil || repo == nil {
		return nil, unavailable
	}
	set, err := repo.FindWorkerAuthByWorkerId(ctx, workerId)
	if err != nil || set == nil || set.Current == nil {
		return nil, unavailable
	}
	info, err := types.LoadNodeInformation(ctx, repo, set.Current.WorkerKeyIdentifier)
	if err != nil || info == nil {
		return nil, unavailable
	}
	return nodeenrollment.EncryptMessage(ctx, m, info)
}

// newHttpProtocolContext returns the getProtocolContext hook of one http
// session. The application's address, scheme and TLS trust come from the stored
// session, as they were when it was authorized, and the credential from the
// session too, encrypted to the requesting worker. A session that should have a
// credential is refused without it, and none is sent for an application reached
// over plain http. The caller gets one fixed text; the reason is logged.
func newHttpProtocolContext(sess *session.Session, src httpContext) ProtocolContextFunc {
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
		const op = "handlers.newHttpProtocolContext"
		// reason is a fixed text of this function. No error of a repository,
		// an encryption or a parse is logged: it could carry secret values.
		refuse := func(reason string) (*anypb.Any, error) {
			event.WriteError(ctx, op, stderrors.New(reason),
				event.WithInfoMsg("refusing connection to http session", "session_id", req.GetSessionId(), "worker_id", req.GetWorkerId()))
			return nil, errors.New(ctx, errors.InvalidParameter, op, "http session input could not be built")
		}
		if sess == nil || req == nil || req.GetSessionId() == "" || req.GetSessionId() != sess.PublicId ||
			connectionId == "" || sess.TargetId == "" || src.credentials == nil {
			return refuse("the request does not match a session with a target")
		}
		u, err := url.Parse(sess.Endpoint)
		if err != nil || u.Scheme != targethttp.Subtype.String() || u.User != nil || u.Hostname() == "" || u.Port() == "" {
			return refuse("the session endpoint is not a valid http endpoint")
		}
		expiration := sess.ExpirationTime.GetTimestamp()
		if expiration == nil {
			return refuse("the session has no expiration time")
		}
		up := sess.HttpUpstream
		if up.Scheme != targethttp.SchemeHttps && up.Scheme != targethttp.SchemeHttp {
			return refuse("the session has no upstream settings")
		}
		if up.CaCertificate != "" && tlstrust.ValidateCACertificate(ctx, up.CaCertificate) != nil {
			return refuse("the CA certificate of the session is invalid")
		}
		if up.TlsServerName != "" && tlstrust.ValidateTLSServerName(ctx, up.TlsServerName) != nil {
			return refuse("the TLS server name of the session is invalid")
		}

		in := &pbs.HttpSessionInput{
			SessionId:          sess.PublicId,
			ConnectionId:       connectionId,
			TargetId:           sess.TargetId,
			UpstreamAddress:    u.Host,
			UpstreamScheme:     up.Scheme,
			UpstreamServerName: up.TlsServerName,
			UpstreamCaPem:      up.CaCertificate,
			Expiration:         timestamppb.New(expiration.AsTime()),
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
		if len(stored) > 0 || up.InjectsCredential {
			switch {
			case len(stored) != 1:
				return refuse("the session does not have exactly one injected credential")
			case up.Scheme != targethttp.SchemeHttps:
				return refuse("a credential is never sent to an application reached over plain http")
			case src.encrypt == nil || req.GetWorkerId() == "":
				return refuse("the credential can not be encrypted to the worker")
			}
			plain, ok := httpInjectedCredential(stored[0])
			if !ok {
				return refuse("the injected credential is not a username and password or a token")
			}
			defer proto.Reset(plain)
			enc, err := src.encrypt(ctx, req.GetWorkerId(), plain)
			if err != nil || len(enc) == 0 {
				return refuse("the credential could not be encrypted to the worker")
			}
			// A short secret can occur in ciphertext by chance.
			for _, secret := range []string{plain.GetPassword(), plain.GetToken()} {
				if len(secret) >= 8 && bytes.Contains(enc, []byte(secret)) {
					return refuse("the encrypted credential contains the secret")
				}
			}
			in.InjectedCredential = enc
		}

		pc, err := anypb.New(in)
		if err != nil {
			return refuse("the session input could not be encoded")
		}
		return pc, nil
	}
}

// httpInjectedCredential converts a stored worker credential. A user name with
// a password is injected as Basic authentication, a token as Bearer.
func httpInjectedCredential(raw session.Credential) (*pbs.HttpInjectedCredential, bool) {
	c := &pbs.Credential{}
	if proto.Unmarshal(raw, c) != nil {
		return nil, false
	}
	if token := c.GetBearerToken().GetToken(); token != "" {
		return &pbs.HttpInjectedCredential{Token: token}, true
	}
	up := c.GetUsernamePassword()
	if up.GetUsername() == "" || up.GetPassword() == "" {
		return nil, false
	}
	return &pbs.HttpInjectedCredential{Username: up.GetUsername(), Password: up.GetPassword()}, true
}

// workerGetsNoPlainCredentials reports whether the sessions of the target only
// ever receive their credential encrypted, in the session input of
// AuthorizeConnection.
func workerGetsNoPlainCredentials(targetId string) bool {
	switch target.SubtypeFromId(targetId).String() {
	case "ssh", "rdp", "kubernetes", targethttp.Subtype.String(), targetpostgres.Subtype.String(), targetmysql.Subtype.String(), targetmongodb.Subtype.String(), targetredis.Subtype.String(), targetmssql.Subtype.String():
		return true
	}
	return false
}
