// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	stderrors "errors"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// kubeInjectionContext is what AuthorizeConnection reads and uses to give the
// worker the credential of a kubernetes session.
type kubeInjectionContext struct {
	// credentials returns the worker credentials stored for the session when
	// it was authorized. Only injected application credentials are stored.
	credentials func(ctx context.Context, sessionId string) ([]session.Credential, error)
	// encrypt encrypts the injected credential to one worker.
	encrypt func(ctx context.Context, workerId string, c *pbs.KubernetesInjectedCredential) ([]byte, error)
}

// kubeInjectionContextFor builds the production kubeInjectionContext of one
// session. What can not be read refuses the session.
func (ws *workerServiceServer) kubeInjectionContextFor(sess *session.Session) kubeInjectionContext {
	const op = "handlers.(workerServiceServer).kubeInjectionContextFor"
	unavailable := errors.E(context.Background(), errors.WithOp(op), errors.WithCode(errors.Internal), errors.WithMsg("kubernetes session state is unavailable"))
	return kubeInjectionContext{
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
		encrypt: func(ctx context.Context, workerId string, c *pbs.KubernetesInjectedCredential) ([]byte, error) {
			return ws.encryptToWorker(ctx, workerId, c, unavailable)
		},
	}
}

// newKubernetesInjectedContext returns the getProtocolContext hook of a
// kubernetes session that injects a credential. relay builds the ids, address
// and TLS trust of the API server, as for a relayed session. A session without
// exactly one usable credential is refused: it is never relayed instead. The
// caller gets one fixed text; the reason is logged.
func newKubernetesInjectedContext(sess *session.Session, relay KubernetesProtocolContextFunc, src kubeInjectionContext) ProtocolContextFunc {
	return func(
		ctx context.Context,
		sessionRepo *session.Repository,
		serversRepo *server.Repository,
		workerAuth common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		workerIds []string,
		connectionId string,
		extension intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.newKubernetesInjectedContext"
		// reason is a fixed text of this function. No error of a repository,
		// an encryption or a parse is logged: it could carry secret values.
		refuse := func(reason string) (*anypb.Any, error) {
			event.WriteError(ctx, op, stderrors.New(reason),
				event.WithInfoMsg("refusing connection to kubernetes session", "session_id", req.GetSessionId(), "worker_id", req.GetWorkerId()))
			return nil, errors.New(ctx, errors.InvalidParameter, op, "kubernetes session input could not be built")
		}
		if sess == nil || req == nil || req.GetSessionId() == "" || req.GetSessionId() != sess.PublicId ||
			req.GetWorkerId() == "" || connectionId == "" || relay == nil || src.credentials == nil || src.encrypt == nil {
			return refuse("the request does not match a kubernetes session")
		}
		expiration := sess.ExpirationTime.GetTimestamp()
		if expiration == nil {
			return refuse("the session has no expiration time")
		}
		pc, err := relay(ctx, sessionRepo, serversRepo, workerAuth, req, workerIds, connectionId, extension)
		if err != nil || pc == nil {
			return refuse("the API server settings of the target are unusable")
		}
		base := &pbs.KubernetesSessionInput{}
		if pc.UnmarshalTo(base) != nil {
			return refuse("the API server settings of the target are unusable")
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
		cred := &pbs.Credential{}
		if proto.Unmarshal(stored[0], cred) != nil {
			return refuse("the injected credential is unreadable")
		}
		defer proto.Reset(cred)
		plain := &pbs.KubernetesInjectedCredential{
			Token:             cred.GetBearerToken().GetToken(),
			ClientCertificate: cred.GetClientCertificate().GetCertificate(),
			ClientKey:         cred.GetClientCertificate().GetPrivateKey(),
		}
		defer proto.Reset(plain)
		// secret is the value that must not be readable outside the worker.
		secret := plain.GetToken()
		if secret == "" {
			if plain.GetClientCertificate() == "" || plain.GetClientKey() == "" {
				return refuse("the injected credential is not a token or a client certificate")
			}
			secret = plain.GetClientKey()
		}
		enc, err := src.encrypt(ctx, req.GetWorkerId(), plain)
		if err != nil || len(enc) == 0 {
			return refuse("the credential could not be encrypted to the worker")
		}
		// A short secret can occur in ciphertext by chance.
		if len(secret) >= 8 && bytes.Contains(enc, []byte(secret)) {
			return refuse("the encrypted credential contains the secret")
		}
		out, err := anypb.New(&pbs.KubernetesInjectedSessionInput{
			Session:            base,
			Expiration:         timestamppb.New(expiration.AsTime()),
			InjectedCredential: enc,
		})
		if err != nil {
			return refuse("the session input could not be encoded")
		}
		return out, nil
	}
}
