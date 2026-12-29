// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/registration"
	"github.com/hashicorp/nodeenrollment/rotation"
	nodeefile "github.com/hashicorp/nodeenrollment/storage/file"
	"github.com/hashicorp/nodeenrollment/types"
	sshworker "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

const (
	e2eUser     = "e2e-user"
	e2ePassword = "canary-e2e-password"
)

func e2eSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}

func e2eListen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// e2eUpstream is an ssh server that records what it was authenticated with.
type e2eUpstream struct {
	addr    string
	hostKey ssh.Signer

	mu    sync.Mutex
	conns int
	auths []string
}

func newE2EUpstream(t *testing.T) *e2eUpstream {
	t.Helper()
	u := &e2eUpstream{hostKey: e2eSigner(t)}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.auths = append(u.auths, c.User()+":"+string(pw))
		return nil, nil
	}}
	cfg.AddHostKey(u.hostKey)
	l := e2eListen(t)
	u.addr = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u.mu.Lock()
			u.conns++
			u.mu.Unlock()
			go func() {
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					_ = c.Close()
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range creqs {
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
						}
					}()
					go func() {
						_, _ = io.Copy(ch, ch)
						_ = ch.Close()
					}()
				}
			}()
		}
	}()
	return u
}

func (u *e2eUpstream) seen() (int, []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.conns, append([]string(nil), u.auths...)
}

// e2eWorker enrolls a node, as a worker's registration does.
func e2eWorker(t *testing.T, ctx context.Context) (nodeenrollment.Storage, *types.NodeCredentials, string) {
	t.Helper()
	storage, err := nodeefile.New(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, storage.Cleanup(ctx)) })
	_, err = rotation.RotateRootCertificates(ctx, storage)
	require.NoError(t, err)
	creds, err := types.NewNodeCredentials(ctx, storage)
	require.NoError(t, err)
	fetch, err := creds.CreateFetchNodeCredentialsRequest(ctx)
	require.NoError(t, err)
	_, err = registration.AuthorizeNode(ctx, storage, fetch)
	require.NoError(t, err)
	resp, err := registration.FetchNodeCredentials(ctx, storage, fetch)
	require.NoError(t, err)
	creds, err = creds.HandleFetchNodeCredentialsResponse(ctx, storage, resp)
	require.NoError(t, err)
	keyId, err := nodeenrollment.KeyIdFromPkix(creds.CertificatePublicKeyPkix)
	require.NoError(t, err)
	return storage, creds, keyId
}

// TestSshInjectionEndToEnd runs a stored credential through the controller's
// ssh session input, the worker's decoder and the worker's session handler to
// an upstream ssh server, with the real node encryption.
func TestSshInjectionEndToEnd(t *testing.T) {
	ctx := context.Background()
	storage, creds, keyId := e2eWorker(t, ctx)
	_, otherCreds, _ := e2eWorker(t, ctx)
	decrypt := func(c *types.NodeCredentials) func(context.Context, []byte, proto.Message) error {
		return func(ctx context.Context, from []byte, to proto.Message) error {
			return nodeenrollment.DecryptMessage(ctx, from, c, to)
		}
	}
	upstream := newE2EUpstream(t)

	stored, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_UsernamePassword{
		UsernamePassword: &pbs.UsernamePassword{Username: e2eUser, Password: e2ePassword},
	}})
	require.NoError(t, err)
	info := SshTargetInfo{
		TargetId:          "tssh_1234567890",
		UpstreamAddress:   upstream.addr,
		Features:          SshFeaturesEnabled,
		InjectionRequired: true,
		PinnedHostKeys:    []string{string(ssh.MarshalAuthorizedKey(upstream.hostKey.PublicKey()))},
		Expiration:        time.Now().Add(time.Hour),
	}
	pc, err := NewSshProtocolContext(staticSshLookup{info}, sshInjection{
		credentials: func(context.Context, string) ([]session.Credential, error) {
			return []session.Credential{stored}, nil
		},
		encrypt: func(ctx context.Context, _ string, plaintext []byte) ([]byte, error) {
			return encryptForNode(ctx, storage, keyId, plaintext)
		},
	})(ctx, nil, nil, nil, &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890", WorkerId: "w_1", SshCredentialInjectionSupported: true}, nil, "sc_1234567890", nil)
	require.NoError(t, err)
	assert.NotContains(t, string(pc.GetValue()), e2ePassword)

	// A worker the credential was not encrypted for refuses the session.
	_, _, err = sshworker.DecodeSessionInput(ctx, decrypt(otherCreds), pc)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), e2ePassword)
	conns, auths := upstream.seen()
	assert.Zero(t, conns, "a refused session must not reach the upstream")
	assert.Empty(t, auths)

	cfg, opts, err := sshworker.DecodeSessionInput(ctx, decrypt(creds), pc)
	require.NoError(t, err)

	events := &e2eReporter{}
	cfg.Reporter = events
	l := e2eListen(t)
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		done <- sshworker.HandleSession(ctx, c, cfg, opts...)
	}()

	// The client holds no credential, and sees only the worker's per-session
	// key, never the upstream's.
	var banner []string
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User:            "anyone",
		HostKeyCallback: ssh.FixedHostKey(cfg.ClientHostKey.PublicKey()),
		BannerCallback: func(m string) error {
			banner = append(banner, m)
			return nil
		},
		Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	s, err := client.NewSession()
	require.NoError(t, err)
	in, err := s.StdinPipe()
	require.NoError(t, err)
	out, err := s.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, s.Shell())
	_, err = in.Write([]byte("ping"))
	require.NoError(t, err)
	got := make([]byte, 4)
	_, err = io.ReadFull(out, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))
	require.NoError(t, client.Close())
	var sessionErr error
	select {
	case sessionErr = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not end")
	}

	_, auths = upstream.seen()
	assert.Equal(t, []string{e2eUser + ":" + e2ePassword}, auths)

	// A target presenting another key gets no credential, and what the worker
	// reports about it holds none. The first session's buffers were zeroed, so
	// the input is decoded again.
	cfg, opts, err = sshworker.DecodeSessionInput(ctx, decrypt(creds), pc)
	require.NoError(t, err)
	cfg.Reporter = events
	cfg.HostKeys.PinnedKeys = []string{string(ssh.MarshalAuthorizedKey(e2eSigner(t).PublicKey()))}
	c1, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer c1.Close()
	c2, err := l.Accept()
	require.NoError(t, err)
	go func() {
		// Complete the client side so the handler reaches the upstream.
		if sc, _, _, cerr := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
			User: "anyone", HostKeyCallback: ssh.FixedHostKey(cfg.ClientHostKey.PublicKey()), Timeout: 5 * time.Second,
		}); cerr == nil {
			_ = sc.Close()
		}
	}()
	mismatchErr := sshworker.HandleSession(ctx, c2, cfg, opts...)
	require.Error(t, mismatchErr)
	_, auths = upstream.seen()
	assert.Len(t, auths, 1, "no credential goes to an unverified target")

	reported := events.all()
	require.NotEmpty(t, reported)
	for _, seen := range append(reported, append(banner, string(got), fmt.Sprint(sessionErr), mismatchErr.Error(), fmt.Sprintf("%+v", pc))...) {
		assert.NotContains(t, seen, e2ePassword)
	}
}

type e2eReporter struct {
	mu   sync.Mutex
	seen []string
}

func (r *e2eReporter) HostKeyFailure(_ context.Context, targetId, fingerprint string) {
	r.add("host_key_failure", targetId, fingerprint)
}

func (r *e2eReporter) SessionRejected(_ context.Context, targetId, reason string) {
	r.add("session_rejected", targetId, reason)
}

func (r *e2eReporter) add(parts ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, fmt.Sprint(parts))
}

func (r *e2eReporter) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}
