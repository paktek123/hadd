// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	sshhandler "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/ssh"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"google.golang.org/protobuf/proto"
)

var errSshInjection = errors.New("handlers: ssh injected credential is unavailable")

// sshInjection is what AuthorizeConnection needs to put the injected
// credential of one session into the ssh session input.
type sshInjection struct {
	// credentials returns the worker credentials stored for the session when
	// it was authorized. Only injected application credentials are stored.
	credentials func(ctx context.Context, sessionId string) ([]session.Credential, error)
	// encrypt encrypts a marshalled SshInjectedCredential to one worker.
	encrypt func(ctx context.Context, workerId string, plaintext []byte) ([]byte, error)
}

// sshInjectionFor builds the production injection for one session.
func (ws *workerServiceServer) sshInjectionFor(sess *session.Session) sshInjection {
	return sshInjection{
		credentials: func(ctx context.Context, sessionId string) ([]session.Credential, error) {
			if ws.sessionRepoFn == nil || sess == nil || sessionId != sess.PublicId {
				return nil, errSshInjection
			}
			repo, err := ws.sessionRepoFn()
			if err != nil {
				return nil, errSshInjection
			}
			return repo.ListSessionCredentials(ctx, sess.ProjectId, sess.PublicId)
		},
		encrypt: func(ctx context.Context, workerId string, plaintext []byte) ([]byte, error) {
			if ws.workerAuthRepoFn == nil || workerId == "" {
				return nil, errSshInjection
			}
			repo, err := ws.workerAuthRepoFn()
			if err != nil || repo == nil {
				return nil, errSshInjection
			}
			set, err := repo.FindWorkerAuthByWorkerId(ctx, workerId)
			if err != nil || set == nil || set.Current == nil {
				return nil, errSshInjection
			}
			return encryptForNode(ctx, repo, set.Current.WorkerKeyIdentifier, plaintext)
		},
	}
}

// encryptForNode encrypts a marshalled SshInjectedCredential to the node with
// keyId, in the form the worker's DecryptFn reads. Errors are one fixed value.
func encryptForNode(ctx context.Context, storage nodeenrollment.Storage, keyId string, plaintext []byte) ([]byte, error) {
	info, err := types.LoadNodeInformation(ctx, storage, keyId)
	if err != nil || info == nil {
		return nil, errSshInjection
	}
	msg := &pbs.SshInjectedCredential{}
	defer func() {
		clear(msg.PrivateKey)
		clear(msg.Passphrase)
		clear(msg.Certificate)
	}()
	if err := proto.Unmarshal(plaintext, msg); err != nil {
		return nil, errSshInjection
	}
	out, err := nodeenrollment.EncryptMessage(ctx, msg, info)
	if err != nil {
		return nil, errSshInjection
	}
	return out, nil
}

// sshInjectedArgs converts a stored worker credential. Only a username with a
// password, a private key, or a private key with its signed certificate can be
// injected. Every other kind is refused. A certificate credential missing
// either half is refused: injecting a bare key would authenticate differently.
func sshInjectedArgs(raw session.Credential) (*sshhandler.InjectedCredentialArgs, error) {
	c := &pbs.Credential{}
	if err := proto.Unmarshal(raw, c); err != nil {
		return nil, errSshInjection
	}
	switch v := c.GetCredential().(type) {
	case *pbs.Credential_UsernamePassword:
		return &sshhandler.InjectedCredentialArgs{
			Username: []byte(v.UsernamePassword.GetUsername()),
			Password: []byte(v.UsernamePassword.GetPassword()),
		}, nil
	case *pbs.Credential_SshPrivateKey:
		return &sshhandler.InjectedCredentialArgs{
			Username:   []byte(v.SshPrivateKey.GetUsername()),
			PrivateKey: []byte(v.SshPrivateKey.GetPrivateKey()),
			Passphrase: []byte(v.SshPrivateKey.GetPrivateKeyPassphrase()),
		}, nil
	case *pbs.Credential_SshCertificate:
		if v.SshCertificate.GetPrivateKey() == "" || v.SshCertificate.GetCertificate() == "" {
			return nil, errSshInjection
		}
		return &sshhandler.InjectedCredentialArgs{
			Username:    []byte(v.SshCertificate.GetUsername()),
			PrivateKey:  []byte(v.SshCertificate.GetPrivateKey()),
			Certificate: []byte(v.SshCertificate.GetCertificate()),
		}, nil
	default:
		return nil, errSshInjection
	}
}
