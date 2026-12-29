// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	"net/url"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targethttp "github.com/paktek123/hadd/internal/target/http"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// httpContext is what AuthorizeConnection reads and uses to build the session
// input of one http session. All of it comes from the controller's own state.
type httpContext struct {
	// target returns the stored target with its credential sources.
	target func(ctx context.Context, targetId string) (target.Target, error)
	// credentials returns the worker credentials stored for the session when
	// it was authorized. Only injected application credentials are stored.
	credentials func(ctx context.Context, sessionId string) ([]session.Credential, error)
	// encrypt encrypts the injected credential to one worker.
	encrypt func(ctx context.Context, workerId string, c *pbs.HttpInjectedCredential) ([]byte, error)
}

// httpContextFor builds the production httpContext of one session. What can not
// be read refuses the session.
func (ws *workerServiceServer) httpContextFor(sess *session.Session) httpContext {
	unavailable := errors.E(context.Background(), errors.WithCode(errors.Internal), errors.WithMsg("http session state is unavailable"))
	return httpContext{
		target: func(ctx context.Context, id string) (target.Target, error) {
			if ws.targetRepoFn == nil {
				return nil, unavailable
			}
			repo, err := ws.targetRepoFn()
			if err != nil || repo == nil {
				return nil, unavailable
			}
			return repo.LookupTarget(ctx, id)
		},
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
			return nodeenrollment.EncryptMessage(ctx, c, info)
		},
	}
}

// newHttpProtocolContext returns the getProtocolContext hook of one http
// session. The application's address comes from the stored session, its scheme
// and TLS trust from the stored target, and the credential from the session,
// encrypted to the requesting worker. A session that should have a credential
// is refused without it, and none is sent for an application reached over plain
// http. Errors are one fixed text.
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
		refuse := func() (*anypb.Any, error) {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "http session input could not be built")
		}
		if sess == nil || req == nil || req.GetSessionId() == "" || req.GetSessionId() != sess.PublicId ||
			connectionId == "" || sess.TargetId == "" || src.target == nil || src.credentials == nil {
			return refuse()
		}
		u, err := url.Parse(sess.Endpoint)
		if err != nil || u.Scheme != targethttp.Subtype.String() || u.User != nil || u.Hostname() == "" || u.Port() == "" {
			return refuse()
		}
		expiration := sess.ExpirationTime.GetTimestamp()
		if expiration == nil {
			return refuse()
		}
		t, err := src.target(ctx, sess.TargetId)
		if err != nil {
			return refuse()
		}
		ht, ok := t.(*targethttp.Target)
		if !ok || ht == nil || ht.Target == nil {
			return refuse()
		}
		ca, serverName, err := ht.TLSTrust(ctx)
		if err != nil {
			return refuse()
		}
		scheme := ht.GetUpstreamScheme()
		if scheme != targethttp.SchemeHttps && scheme != targethttp.SchemeHttp {
			return refuse()
		}

		in := &pbs.HttpSessionInput{
			SessionId:          sess.PublicId,
			ConnectionId:       connectionId,
			TargetId:           sess.TargetId,
			UpstreamAddress:    u.Host,
			UpstreamScheme:     scheme,
			UpstreamServerName: serverName,
			UpstreamCaPem:      ca,
			Expiration:         timestamppb.New(expiration.AsTime()),
		}

		stored, err := src.credentials(ctx, sess.PublicId)
		defer func() {
			for _, c := range stored {
				clear(c)
			}
		}()
		if err != nil {
			return refuse()
		}
		if len(stored) > 0 || len(ht.GetCredentialSources()) > 0 {
			if len(stored) != 1 || scheme != targethttp.SchemeHttps || src.encrypt == nil || req.GetWorkerId() == "" {
				return refuse()
			}
			plain, ok := httpInjectedCredential(stored[0])
			if !ok {
				return refuse()
			}
			defer proto.Reset(plain)
			enc, err := src.encrypt(ctx, req.GetWorkerId(), plain)
			if err != nil || len(enc) == 0 || bytes.Contains(enc, []byte(plain.GetPassword())) {
				return refuse()
			}
			in.InjectedCredential = enc
		}

		pc, err := anypb.New(in)
		if err != nil {
			return refuse()
		}
		return pc, nil
	}
}

// httpInjectedCredential converts a stored worker credential. Only a user name
// with a password can be injected, as Basic authentication. No credential type
// carries a bare token yet.
func httpInjectedCredential(raw session.Credential) (*pbs.HttpInjectedCredential, bool) {
	c := &pbs.Credential{}
	if proto.Unmarshal(raw, c) != nil {
		return nil, false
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
	case "ssh", targethttp.Subtype.String():
		return true
	}
	return false
}
