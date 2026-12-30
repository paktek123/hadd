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
	"github.com/paktek123/hadd/internal/target/rdp"
	"github.com/paktek123/hadd/internal/target/tlstrust"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// rdpContext is what AuthorizeConnection reads and uses to build the session
// input of one rdp session.
type rdpContext struct {
	// credentials returns the worker credentials stored for the session when
	// it was authorized. Only injected application credentials are stored.
	credentials func(ctx context.Context, sessionId string) ([]session.Credential, error)
	// recorded reports whether the target of the session records it.
	recorded func(ctx context.Context, targetId string) (bool, error)
	// encrypt encrypts the injected credential to one worker.
	encrypt func(ctx context.Context, workerId string, c *pbs.RdpInjectedCredential) ([]byte, error)
}

// rdpContextFor builds the production rdpContext of one session.
func (ws *workerServiceServer) rdpContextFor(sess *session.Session) rdpContext {
	const op = "handlers.(workerServiceServer).rdpContextFor"
	unavailable := errors.E(context.Background(), errors.WithOp(op), errors.WithCode(errors.Internal), errors.WithMsg("rdp session state is unavailable"))
	return rdpContext{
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
		recorded: func(ctx context.Context, targetId string) (bool, error) {
			if ws.targetRepoFn == nil {
				return false, unavailable
			}
			repo, err := ws.targetRepoFn()
			if err != nil || repo == nil {
				return false, unavailable
			}
			t, err := repo.LookupTarget(ctx, targetId)
			if err != nil || t == nil || t.GetType() != rdp.Subtype {
				return false, unavailable
			}
			return t.GetEnableSessionRecording(), nil
		},
		encrypt: func(ctx context.Context, workerId string, c *pbs.RdpInjectedCredential) ([]byte, error) {
			return ws.encryptToWorker(ctx, workerId, c, unavailable)
		},
	}
}

// newRdpProtocolContext returns the getProtocolContext hook of one rdp session.
// A session that neither injected a credential when it was authorized nor holds
// one is left to relay, which serves it as before. Any other session needs the
// CA certificate, the server name and one username and password credential,
// with or without a domain, or it is refused: it is never relayed. When the
// target records, the input is sent as RdpRecordedSessionInput, and a session
// with no injected credential is refused. The caller gets one fixed text; the
// reason is logged.
func newRdpProtocolContext(sess *session.Session, src rdpContext, relay ProtocolContextFunc) ProtocolContextFunc {
	return func(
		ctx context.Context,
		sessRepo *session.Repository,
		serverRepo *server.Repository,
		workerAuthFactory common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		workerKeyIds []string,
		connectionId string,
		ext intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.newRdpProtocolContext"
		// reason is a fixed text of this function. No error of a repository,
		// an encryption or a parse is logged: it could carry secret values.
		refuse := func(reason string) (*anypb.Any, error) {
			event.WriteError(ctx, op, stderrors.New(reason),
				event.WithInfoMsg("refusing connection to rdp session", "session_id", req.GetSessionId(), "worker_id", req.GetWorkerId()))
			return nil, errors.New(ctx, errors.InvalidParameter, op, "rdp session input could not be built")
		}
		if sess == nil || req == nil || req.GetSessionId() == "" || req.GetSessionId() != sess.PublicId ||
			connectionId == "" || sess.TargetId == "" || relay == nil || src.credentials == nil || src.recorded == nil || src.encrypt == nil {
			return refuse("the request does not match a session with a target")
		}
		if target.SubtypeFromId(sess.TargetId) != rdp.Subtype {
			return refuse("the session is not an rdp session")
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
		record, err := src.recorded(ctx, sess.TargetId)
		if err != nil {
			return refuse("the recording setting of the target could not be read")
		}
		up := sess.RdpUpstream
		if len(stored) == 0 && !up.InjectsCredential {
			if record {
				return refuse("a recorded session needs an injected credential")
			}
			return relay(ctx, sessRepo, serverRepo, workerAuthFactory, req, workerKeyIds, connectionId, ext)
		}

		if len(stored) != 1 {
			return refuse("the session does not have exactly one injected credential")
		}
		if req.GetWorkerId() == "" {
			return refuse("the credential can not be encrypted to the worker")
		}
		u, err := url.Parse(sess.Endpoint)
		if err != nil || u.Scheme != rdp.Subtype.String() || u.User != nil || u.Hostname() == "" || u.Port() == "" {
			return refuse("the session endpoint is not a valid rdp endpoint")
		}
		expiration := sess.ExpirationTime.GetTimestamp()
		if expiration == nil {
			return refuse("the session has no expiration time")
		}
		if up.CaCertificate == "" || tlstrust.ValidateCACertificate(ctx, up.CaCertificate) != nil {
			return refuse("the session has no valid CA certificate")
		}
		if up.TlsServerName == "" || tlstrust.ValidateTLSServerName(ctx, up.TlsServerName) != nil {
			return refuse("the session has no valid TLS server name")
		}
		plain, ok := rdpInjectedCredential(stored[0])
		if !ok {
			return refuse("the injected credential is not a username and password")
		}
		defer proto.Reset(plain)
		enc, err := src.encrypt(ctx, req.GetWorkerId(), plain)
		if err != nil || len(enc) == 0 {
			return refuse("the credential could not be encrypted to the worker")
		}
		// A short password can occur in ciphertext by chance.
		if len(plain.GetPassword()) >= 8 && bytes.Contains(enc, []byte(plain.GetPassword())) {
			return refuse("the encrypted credential contains the password")
		}

		input := &pbs.RdpSessionInput{
			SessionId:          sess.PublicId,
			ConnectionId:       connectionId,
			TargetId:           sess.TargetId,
			UpstreamAddress:    u.Host,
			UpstreamServerName: up.TlsServerName,
			UpstreamCaPem:      up.CaCertificate,
			Expiration:         timestamppb.New(expiration.AsTime()),
			InjectedCredential: enc,
		}
		var msg proto.Message = input
		if record {
			// A worker that can not record does not know this message and
			// refuses the session.
			msg = &pbs.RdpRecordedSessionInput{Session: input}
		}
		pc, err := anypb.New(msg)
		if err != nil {
			return refuse("the session input could not be encoded")
		}
		return pc, nil
	}
}

// rdpInjectedCredential converts a stored worker credential. Only a user name
// and password, with or without a domain, can sign in to an RDP server.
func rdpInjectedCredential(raw session.Credential) (*pbs.RdpInjectedCredential, bool) {
	c := &pbs.Credential{}
	if proto.Unmarshal(raw, c) != nil {
		return nil, false
	}
	out := &pbs.RdpInjectedCredential{}
	switch v := c.GetCredential().(type) {
	case *pbs.Credential_UsernamePassword:
		out.Username, out.Password = v.UsernamePassword.GetUsername(), v.UsernamePassword.GetPassword()
	case *pbs.Credential_UsernamePasswordDomain:
		out.Username, out.Password = v.UsernamePasswordDomain.GetUsername(), v.UsernamePasswordDomain.GetPassword()
		out.Domain = v.UsernamePasswordDomain.GetDomain()
	}
	if out.Username == "" || out.Password == "" {
		return nil, false
	}
	return out, true
}
