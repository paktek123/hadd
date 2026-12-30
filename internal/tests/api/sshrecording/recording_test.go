// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sshrecording_test records an ssh session through a controller and a
// worker, from enabling recording on the target to the upload.
package sshrecording_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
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
	"github.com/paktek123/hadd/api/credentials"
	"github.com/paktek123/hadd/api/credentialstores"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/sessionrecordings"
	"github.com/paktek123/hadd/api/storagebuckets"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/db"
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
	// output is the content of the uploaded channel output files.
	output [][]byte
}

func (s *recordingStore) PutObject(ctx context.Context, req *plgpb.PutObjectRequest, opts ...grpc.CallOption) (*plgpb.PutObjectResponse, error) {
	var content []byte
	if strings.HasSuffix(req.GetKey(), "/messages-outbound.data") {
		b, err := os.ReadFile(req.GetPath())
		if err != nil {
			return nil, err
		}
		content = b
	}
	res, err := s.StoragePluginServiceClient.PutObject(ctx, req, opts...)
	if err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.keys = append(s.keys, req.GetKey())
		if content != nil {
			s.output = append(s.output, content)
		}
	}
	return res, err
}

func (s *recordingStore) uploaded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

func (s *recordingStore) uploadedOutput() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.output)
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
					_ = r.Reply(r.Type == "exec", nil)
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

	// The worker and the controller share the in memory store.
	store := &recordingStore{StoragePluginServiceClient: c1.StoragePluginClient(controller.DefaultTestPluginId)}
	require.NotNil(t, store.StoragePluginServiceClient)
	workerConf, err := config.DevWorker()
	require.NoError(t, err)
	workerConf.Worker.Name = "w1"
	// The key that wraps the keys of a recording, which the controller has too.
	bsrSeal := slices.IndexFunc(conf.Seals, func(k *configutil.KMS) bool {
		return slices.Contains(k.Purpose, globals.KmsPurposeBsr)
	})
	require.NotEqual(t, -1, bsrSeal)
	workerConf.Seals = append(workerConf.Seals, &configutil.KMS{
		Type:    "aead",
		Purpose: []string{globals.KmsPurposeBsr},
		Config:  maps.Clone(conf.Seals[bsrSeal].Config),
	})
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
	dir := authz.SessionId + "/" + authz.SessionId + ".bsr/"
	assert.Subset(t, store.uploaded(), []string{dir + "session-meta.json", dir + "session-recording-summary.json", dir + "SHA256SUM.sig"})

	// The worker then reports the upload.
	require.Eventually(t, func() bool {
		recordings, err := sessionrecordings.NewClient(client).List(ctx, "global", sessionrecordings.WithRecursive(true))
		return err == nil && len(recordings.Items) == 1 && recordings.Items[0].StorageBucketId == bucket.Item.Id &&
			recordings.Items[0].State == "available"
	}, 30*time.Second, 100*time.Millisecond)

	// The bucket holds the output encrypted; the download below decrypts it.
	outputs := store.uploadedOutput()
	require.Len(t, outputs, 1)
	assert.NotContains(t, string(outputs[0]), "recorded")
	scanner, err := bsr.NewChunkScanner(ctx, bytes.NewReader(outputs[0]))
	require.NoError(t, err)
	head, err := scanner.Scan(ctx)
	require.NoError(t, err)
	assert.Equal(t, bsr.SealedEncryption, head.(*bsr.HeaderChunk).Encryption)

	downloadRecording(t, client, c1, authz.SessionId)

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

// downloadRecording checks the asciicast of the recorded session, by session
// id and recording id, also once the session itself is deleted.
func downloadRecording(t *testing.T, client *api.Client, c *controller.TestController, sessionId string) {
	t.Helper()
	ctx := t.Context()
	rc := sessionrecordings.NewClient(client)
	list, err := rc.List(ctx, "global", sessionrecordings.WithRecursive(true))
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	recordingId := list.Items[0].Id
	assert.Contains(t, list.Items[0].AuthorizedActions, "download")

	download := func(id string) {
		t.Helper()
		r, err := rc.Download(ctx, id)
		require.NoError(t, err)
		defer r.Close()
		got, err := io.ReadAll(r)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(got)), "\n")
		require.Len(t, lines, 2, "%s", got)
		var header struct {
			Version, Width, Height int
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &header), "%s", got)
		assert.Equal(t, 2, header.Version)
		assert.Positive(t, header.Width)
		var event []any
		require.NoError(t, json.Unmarshal([]byte(lines[1]), &event), "%s", got)
		require.Len(t, event, 3)
		assert.Equal(t, []any{"o", "recorded\n"}, event[1:])
	}
	download(sessionId)
	download(recordingId)

	// A refused download answers with the API error.
	refusedWith := func(kind string, r io.ReadCloser, err error) {
		t.Helper()
		assert.Nil(t, r)
		assert.ErrorContains(t, err, `"kind":"`+kind+`"`)
	}
	r, err := rc.Download(ctx, recordingId, sessionrecordings.WithMimeType("video/webm"))
	refusedWith("InvalidArgument", r, err)
	r, err = rc.Download(ctx, "sr_doesnotexist")
	refusedWith("NotFound", r, err)
	anonymous := client.Clone()
	anonymous.SetToken("")
	r, err = sessionrecordings.NewClient(anonymous).Download(ctx, recordingId)
	refusedWith("Unauthenticated", r, err)

	// Terminated sessions are deleted after a while; their recordings stay.
	rw := db.New(c.DbConn())
	n, err := rw.Exec(ctx, "delete from session where public_id = ?", []any{sessionId})
	require.NoError(t, err)
	require.Equal(t, 1, n)
	download(recordingId)
	download(sessionId)
}
