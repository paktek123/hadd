// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sshrecording_test records an ssh session through a controller and a
// worker, from enabling recording on the target to the upload.
package sshrecording_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-secure-stdlib/configutil/v2"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/authtokens"
	"github.com/paktek123/hadd/api/credentials"
	"github.com/paktek123/hadd/api/credentialstores"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/sessionrecordings"
	"github.com/paktek123/hadd/api/sessions"
	"github.com/paktek123/hadd/api/storagebuckets"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/cmd/commands/sessionscmd"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/plugin/loopback"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
)

// recordingStore keeps the keys of the objects the worker uploads.
type recordingStore struct {
	plgpb.StoragePluginServiceClient

	mu   sync.Mutex
	keys []string
}

func (s *recordingStore) PutObject(ctx context.Context, req *plgpb.PutObjectRequest, opts ...grpc.CallOption) (*plgpb.PutObjectResponse, error) {
	res, err := s.StoragePluginServiceClient.PutObject(ctx, req, opts...)
	if err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.keys = append(s.keys, req.GetKey())
	}
	return res, err
}

func (s *recordingStore) uploaded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}

// upstream is an ssh server that answers every exec request with "recorded".
func upstream(t *testing.T, hostKey ssh.Signer) net.Addr {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, chReqs, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range chReqs {
					_ = r.Reply(r.Type == "exec" || r.Type == "pty-req", nil)
					if r.Type == "exec" {
						_, _ = io.WriteString(ch, "recorded\n")
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						_ = ch.Close()
					}
				}
			}()
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr()
}

// screen collects what a moderator is shown.
type screen struct {
	mu  sync.Mutex
	out strings.Builder
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

func (s *screen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

// moderatedSession requires a moderator on the target and checks, through the
// API and a real worker, that a session is held until one is watching, that
// they see its output and that it ends when they leave.
func moderatedSession(t *testing.T, asUser *api.Client, user *authtokens.AuthToken, admin *api.Client, adminToken, adminTokenId, targetId string) {
	t.Helper()
	ctx := t.Context()
	admin.SetToken(adminToken)
	asUser.SetToken(user.Token)
	tcl := targets.NewClient(admin)

	current, err := tcl.Read(ctx, targetId)
	require.NoError(t, err)
	required, err := tcl.Update(ctx, targetId, current.Item.Version, targets.WithSshTargetRequireModerator(true))
	require.NoError(t, err)
	assert.Equal(t, true, required.Item.Attributes["require_moderator"])
	read, err := tcl.Read(ctx, targetId)
	require.NoError(t, err)
	assert.Equal(t, true, read.Item.Attributes["require_moderator"])
	// Recording stays on while a moderator is required.
	_, err = tcl.Update(ctx, targetId, read.Item.Version, targets.WithSshTargetEnableSessionRecording(false))
	assertRefused(t, err)

	rc := roles.NewClient(admin)
	role, err := rc.Create(ctx, "p_1234567890")
	require.NoError(t, err)
	withPrincipals, err := rc.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{user.UserId})
	require.NoError(t, err)
	_, err = rc.AddGrants(ctx, role.Item.Id, withPrincipals.Item.Version, []string{"ids=*;type=target;actions=authorize-session"})
	require.NoError(t, err)

	// The moderator needs the grant on the project's sessions.
	me, err := authtokens.NewClient(admin).Read(ctx, adminTokenId)
	require.NoError(t, err)
	moderators, err := rc.Create(ctx, "p_1234567890")
	require.NoError(t, err)
	moderator, err := rc.AddPrincipals(ctx, moderators.Item.Id, moderators.Item.Version, []string{me.Item.UserId})
	require.NoError(t, err)
	_, err = rc.AddGrants(ctx, moderators.Item.Id, moderator.Item.Version, []string{"ids=*;type=session;actions=read,observe,moderate"})
	require.NoError(t, err)

	authorized, err := targets.NewClient(asUser).AuthorizeSession(ctx, targetId)
	require.NoError(t, err)
	authz, err := authorized.GetSessionAuthorization()
	require.NoError(t, err)
	proxyCtx, stopProxy := context.WithCancel(ctx)
	pxy, err := proxy.New(proxyCtx, authz.AuthorizationToken)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- pxy.Start(proxy.WithSkipSessionTeardown(true)) }()
	t.Cleanup(func() { stopProxy(); <-done })
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	local := pxy.ListenerAddress(lctx)
	require.NotEmpty(t, local)

	type dialed struct {
		client *ssh.Client
		err    error
	}
	answered := make(chan dialed, 1)
	go func() {
		c, err := ssh.Dial("tcp", local, &ssh.ClientConfig{User: "ignored", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		answered <- dialed{c, err}
	}()
	select {
	case d := <-answered:
		t.Fatalf("answered with no moderator: %v", d.err)
	case <-time.After(3 * time.Second):
	}

	ticket, err := sessions.NewClient(admin).Moderate(ctx, authz.SessionId)
	require.NoError(t, err)
	moderatorCtx, leave := context.WithCancel(ctx)
	shown := &screen{}
	left := make(chan struct{})
	go func() {
		defer close(left)
		reason, err := sessionscmd.Watch(moderatorCtx, ticket.Item, shown)
		t.Log("moderator stopped:", reason, err)
	}()
	defer func() { leave(); <-left }()

	var sshClient *ssh.Client
	select {
	case d := <-answered:
		require.NoError(t, d.err)
		sshClient = d.client
	case <-time.After(20 * time.Second):
		t.Fatal("the held connection was not carried")
	}
	defer sshClient.Close()
	// Someone who only watches is shown the same.
	observation, err := sessions.NewClient(admin).Observe(ctx, authz.SessionId)
	require.NoError(t, err)
	observerCtx, stopWatching := context.WithCancel(ctx)
	watched := &screen{}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		reason, err := sessionscmd.Watch(observerCtx, observation.Item, watched)
		t.Log("observer stopped:", reason, err)
	}()
	defer func() { stopWatching(); <-stopped }()
	// Attaching takes a moment, and only what is written afterwards is shown.
	time.Sleep(2 * time.Second)

	// The moderator would not be shown a command run without a terminal.
	unseen, err := sshClient.NewSession()
	require.NoError(t, err)
	_, err = unseen.Output("run")
	require.Error(t, err)
	session, err := sshClient.NewSession()
	require.NoError(t, err)
	require.NoError(t, session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}))
	out, err := session.Output("run")
	require.NoError(t, err)
	assert.Equal(t, "recorded\n", string(out))
	require.Eventually(t, func() bool { return strings.Contains(shown.String(), "recorded") }, 10*time.Second, 50*time.Millisecond, "shown: %q", shown.String())
	require.Eventually(t, func() bool { return strings.Contains(watched.String(), "recorded") }, 10*time.Second, 50*time.Millisecond, "watched: %q", watched.String())

	// The connection ends with the last moderator.
	closed := make(chan struct{})
	go func() { _ = sshClient.Wait(); close(closed) }()
	leave()
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("the connection outlived its moderator")
	}

	current, err = tcl.Read(ctx, targetId)
	require.NoError(t, err)
	off, err := tcl.Update(ctx, targetId, current.Item.Version, targets.WithSshTargetRequireModerator(false))
	require.NoError(t, err)
	assert.NotContains(t, off.Item.Attributes, "require_moderator")
}

// assertRefused checks that the controller refused a request as invalid.
func assertRefused(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	apiErr := api.AsServerError(err)
	require.NotNil(t, apiErr, err)
	assert.Equal(t, 400, apiErr.Response().StatusCode(), err)
}

func TestRecordedSshSession(t *testing.T) {
	ctx := t.Context()
	logger := hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error})
	conf, err := config.DevController()
	require.NoError(t, err)
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		WorkerRPCGracePeriod:   helper.DefaultControllerRPCGracePeriod,
	})
	helper.ExpectWorkers(t, c1)

	lp, err := loopback.NewLoopbackPlugin()
	require.NoError(t, err)
	store := &recordingStore{StoragePluginServiceClient: loopback.NewWrappingPluginStorageClient(lp)}
	workerConf, err := config.DevWorker()
	require.NoError(t, err)
	workerConf.Worker.Name = "w1"
	// The key that wraps the keys of a recording.
	workerConf.Seals = append(workerConf.Seals, &configutil.KMS{
		Type:    "aead",
		Purpose: []string{globals.KmsPurposeBsr},
		Config:  map[string]string{"aead_type": "aes-gcm", "key": config.DevKeyGeneration(), "key_id": "bsr"},
	})
	// Nobody watches a session unless it can be audited.
	workerConf.Eventing = &event.EventerConfig{
		AuditEnabled:        true,
		ErrorEventsDisabled: true,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: t.TempDir(), FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	}
	recordingPath := t.TempDir()
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Config:           workerConf,
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name:                       "w1",
		WorkerRecordingStoragePath: recordingPath,
		StoragePluginClients:       map[string]plgpb.StoragePluginServiceClient{"loopback": store},
	})
	helper.ExpectWorkers(t, c1, w1)

	hostKey := signer(t)
	addr := upstream(t, hostKey).(*net.TCPAddr)

	client := c1.Client()
	client.SetToken(c1.Token().Token)
	tcl := targets.NewClient(client)

	bucket, err := storagebuckets.NewClient(client).Create(ctx, "global",
		storagebuckets.WithPluginName("loopback"),
		storagebuckets.WithBucketName("default"),
		storagebuckets.WithWorkerFilter(`"dev" in "/tags/type"`),
		storagebuckets.WithAttributes(map[string]any{"region": "test"}),
		storagebuckets.WithSecrets(map[string]any{"access_key_id": "test-key-id", "secret_access_key": "test-secret"}))
	require.NoError(t, err)

	target, err := tcl.Create(ctx, "ssh", "p_1234567890",
		targets.WithName("recorded"), targets.WithAddress("127.0.0.1"),
		targets.WithSshTargetDefaultPort(uint32(addr.Port)),
		targets.WithSshTargetHostKeyPolicyKeys([]string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey.PublicKey())))}))
	require.NoError(t, err)

	version := target.Item.Version
	refused := func(_ *targets.TargetUpdateResult, err error) {
		t.Helper()
		assertRefused(t, err)
	}
	record := []targets.Option{targets.WithSshTargetEnableSessionRecording(true), targets.WithSshTargetStorageBucketId(bucket.Item.Id)}
	// Without an injected credential the session could not be recorded.
	refused(tcl.Update(ctx, target.Item.Id, version, record...))

	cstore, err := credentialstores.NewClient(client).Create(ctx, "static", "p_1234567890")
	require.NoError(t, err)
	cred, err := credentials.NewClient(client).Create(ctx, "username_password", cstore.Item.Id,
		credentials.WithUsernamePasswordCredentialUsername("recorded-user"),
		credentials.WithUsernamePasswordCredentialPassword("test-password"))
	require.NoError(t, err)
	added, err := tcl.AddCredentialSources(ctx, target.Item.Id, version,
		targets.WithInjectedApplicationCredentialSourceIds([]string{cred.Item.Id}))
	require.NoError(t, err)
	version = added.Item.Version

	// Both fields are needed.
	refused(tcl.Update(ctx, target.Item.Id, version, targets.WithSshTargetStorageBucketId(bucket.Item.Id)))
	refused(tcl.Update(ctx, target.Item.Id, version, targets.WithSshTargetEnableSessionRecording(true)))
	updated, err := tcl.Update(ctx, target.Item.Id, version, record...)
	require.NoError(t, err)
	version = updated.Item.Version
	assert.Equal(t, true, updated.Item.Attributes["enable_session_recording"])
	assert.Equal(t, bucket.Item.Id, updated.Item.Attributes["storage_bucket_id"])
	// A recorded target keeps its storage bucket, host key policy and
	// injected credential.
	refused(tcl.Update(ctx, target.Item.Id, version, targets.DefaultSshTargetStorageBucketId()))
	refused(tcl.Update(ctx, target.Item.Id, version, targets.DefaultSshTargetHostKeyPolicyKeys()))
	_, err = tcl.RemoveCredentialSources(ctx, target.Item.Id, version,
		targets.WithInjectedApplicationCredentialSourceIds([]string{cred.Item.Id}))
	assertRefused(t, err)
	_, err = tcl.SetCredentialSources(ctx, target.Item.Id, version, targets.DefaultInjectedApplicationCredentialSourceIds())
	assertRefused(t, err)

	authorized, err := tcl.AuthorizeSession(ctx, target.Item.Id)
	require.NoError(t, err)
	authz, err := authorized.GetSessionAuthorization()
	require.NoError(t, err)
	proxyCtx, stopProxy := context.WithCancel(ctx)
	pxy, err := proxy.New(proxyCtx, authz.AuthorizationToken)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- pxy.Start(proxy.WithSkipSessionTeardown(true)) }()
	t.Cleanup(func() { stopProxy(); <-done })
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	local := pxy.ListenerAddress(lctx)
	require.NotEmpty(t, local)

	sshClient, err := ssh.Dial("tcp", local, &ssh.ClientConfig{
		User:            "ignored",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	require.NoError(t, err)
	session, err := sshClient.NewSession()
	require.NoError(t, err)
	out, err := session.Output("run")
	require.NoError(t, err)
	assert.Equal(t, "recorded\n", string(out))
	require.NoError(t, sshClient.Close())

	// The scratch copy is removed only once every file of the recording is in
	// the bucket. The bucket is also written to before the session.
	scratch := filepath.Join(recordingPath, "ssh-scratch", authz.SessionId)
	require.Eventually(t, func() bool {
		_, err := os.Stat(scratch)
		return errors.Is(err, fs.ErrNotExist)
	}, 30*time.Second, 100*time.Millisecond, "uploaded: %v", store.uploaded())
	bsr := authz.SessionId + "/" + authz.SessionId + ".bsr/"
	assert.Subset(t, store.uploaded(), []string{bsr + "session-meta.json", bsr + "session-recording-summary.json", bsr + "SHA256SUM.sig"})

	// The worker then reports the upload.
	require.Eventually(t, func() bool {
		recordings, err := sessionrecordings.NewClient(client).List(ctx, "global", sessionrecordings.WithRecursive(true))
		return err == nil && len(recordings.Items) == 1 && recordings.Items[0].StorageBucketId == bucket.Item.Id &&
			recordings.Items[0].State == "available"
	}, 30*time.Second, 100*time.Millisecond)

	moderatedSession(t, client.Clone(), c1.UnprivilegedToken(), client, c1.Token().Token, c1.Token().Id, target.Item.Id)

	// Recording can be turned off again, and the credential then removed.
	current, err := tcl.Read(ctx, target.Item.Id)
	require.NoError(t, err)
	off, err := tcl.Update(ctx, target.Item.Id, current.Item.Version, targets.WithSshTargetEnableSessionRecording(false))
	require.NoError(t, err)
	assert.NotContains(t, off.Item.Attributes, "enable_session_recording")
	_, err = tcl.RemoveCredentialSources(ctx, target.Item.Id, off.Item.Version,
		targets.WithInjectedApplicationCredentialSourceIds([]string{cred.Item.Id}))
	require.NoError(t, err)
}
