// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/registration"
	"github.com/hashicorp/nodeenrollment/rotation"
	nodeefile "github.com/hashicorp/nodeenrollment/storage/file"
	"github.com/hashicorp/nodeenrollment/types"
	sshworker "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook"
	runbookdb "github.com/paktek123/hadd/internal/runbook/db"
	"github.com/paktek123/hadd/internal/runbook/runaccess"
	"github.com/paktek123/hadd/internal/runbook/runrequest"
	"github.com/paktek123/hadd/internal/runbook/sessiongate"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targetssh "github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

type runbookTestEvents struct {
	types  []runbook.EventType
	events []runbook.Event
	err    error
}

func (e *runbookTestEvents) Emit(_ context.Context, ev runbook.Event) error {
	if e.err != nil {
		return e.err
	}
	e.types = append(e.types, ev.Type)
	e.events = append(e.events, ev)
	return nil
}

type reporterFunc func(context.Context, string, runbook.Outcome) error

func (f reporterFunc) ReportRunbookResult(ctx context.Context, sessionId string, outcome runbook.Outcome) error {
	return f(ctx, sessionId, outcome)
}

// enrolledWorker returns a worker and the id of its node key.
func enrolledWorker(t *testing.T, ctx context.Context, conn *db.DB, wrapper wrapping.Wrapper, kmsCache *kms.Kms) (string, string) {
	t.Helper()
	rw := db.New(conn)
	authStorage, err := server.NewRepositoryStorage(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	if _, err := types.LoadRootCertificates(ctx, authStorage); err != nil {
		_, err = rotation.RotateRootCertificates(ctx, authStorage)
		require.NoError(t, err)
	}
	workerId := server.TestPkiWorker(t, conn, wrapper).GetPublicId()
	nodeStorage, err := nodeefile.New(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, nodeStorage.Cleanup(ctx)) })
	creds, err := types.NewNodeCredentials(ctx, nodeStorage)
	require.NoError(t, err)
	fetch, err := creds.CreateFetchNodeCredentialsRequest(ctx)
	require.NoError(t, err)
	state, err := server.AttachWorkerIdToState(ctx, workerId)
	require.NoError(t, err)
	_, err = registration.AuthorizeNode(ctx, authStorage, fetch, nodeenrollment.WithState(state))
	require.NoError(t, err)
	keyId, err := nodeenrollment.KeyIdFromPkix(creds.CertificatePublicKeyPkix)
	require.NoError(t, err)
	return workerId, keyId
}

type runbookAccessEvents struct{}

func (runbookAccessEvents) Emit(context.Context, runaccess.Event) error { return nil }

type runbookDecider string

func (d runbookDecider) CanDecide(_ context.Context, userId, _, _ string) bool {
	return userId == string(d)
}

// runbookTarget is an ssh server that records the requests of its channels.
func runbookTarget(t *testing.T) (addr string, hostKey ssh.Signer, seen func() []string) {
	t.Helper()
	hostKey = e2eSigner(t)
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostKey)
	l := e2eListen(t)
	var mu sync.Mutex
	var requests []string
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
					var env struct{ Name, Value string }
					var exec struct{ Command string }
					mu.Lock()
					switch {
					case r.Type == "env" && ssh.Unmarshal(r.Payload, &env) == nil:
						requests = append(requests, "env "+env.Name+"="+env.Value)
					case r.Type == "exec" && ssh.Unmarshal(r.Payload, &exec) == nil:
						requests = append(requests, "exec "+exec.Command)
					default:
						requests = append(requests, r.Type)
					}
					mu.Unlock()
					_ = r.Reply(true, nil)
					if r.Type == "exec" {
						_, _ = ch.Write([]byte("ran\n"))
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
	return l.Addr().String(), hostKey, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), requests...)
	}
}

// TestRunbookRunEndToEnd takes an approved run from the database through the
// controller's session input, the worker's decoder and its session handler to
// an ssh server, with the real node encryption.
func TestRunbookRunEndToEnd(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)

	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	tar := targetssh.TestTarget(ctx, t, conn, composed.ProjectId, "runbook target")
	composed.TargetId = tar.GetPublicId()
	target.TestTargetAddress(t, conn, tar.GetPublicId(), "127.0.0.1")
	composed.HostSetId, composed.HostId = "", ""
	approver := iam.TestUser(t, iamRepo, "global").PublicId
	sid := session.TestSession(t, conn, wrapper, composed).PublicId
	sess := &session.Session{PublicId: sid, TargetId: composed.TargetId}

	script := []byte("echo \"$RB_SERVICE\"\n")
	sha := strings.Repeat("a", 40)
	fetcher := &source.FakeFetcher{}
	fetcher.Add(sha, "restart.sh", script)
	definitions, err := runbookdb.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	def, err := runbook.NewStoredDefinition("rb_1234567890", composed.ProjectId, runbook.Definition{
		Name: "restart", Interpreter: "sh", Script: script,
		Parameters: []runbook.Parameter{{Name: "SERVICE", Type: runbook.TypeString, Regex: "[a-z]+", Required: true}},
		Selector:   runbook.TargetSelector{TargetIDs: []string{composed.TargetId}},
	}, sha, "restart.sh")
	require.NoError(t, err)
	def.Repository = "ops"
	def, err = definitions.Create(ctx, def)
	require.NoError(t, err)

	events := &runbookTestEvents{}
	deps := runrequest.Deps{
		Reader: rw, Writer: rw, Kms: kmsCache, Definitions: definitions, Fetcher: fetcher,
		Events: events, Access: runbookAccessEvents{}, Authorizer: runbookDecider(approver),
	}
	service, err := runrequest.New(deps)
	require.NoError(t, err)
	starter, err := runrequest.NewStarter(deps)
	require.NoError(t, err)

	storage, creds, keyId := e2eWorker(t, ctx)
	// The worker that is given the run and reports it, and another one.
	workerId, reportKeyId := enrolledWorker(t, ctx, conn, wrapper, kmsCache)
	_, otherKeyId := enrolledWorker(t, ctx, conn, wrapper, kmsCache)
	finisher, err := runrequest.NewFinisher(rw, rw, events)
	require.NoError(t, err)
	serversRepo, err := server.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	results, err := NewRunbookResultHandler(ctx, finisher, func() (*server.Repository, error) { return serversRepo, nil })
	require.NoError(t, err)
	report := func(keyId, sessionId string, outcome runbook.Outcome) error {
		_, err := results.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), &pbs.ReportRunbookResultRequest{SessionId: sessionId, Outcome: string(outcome)})
		return err
	}
	sshworker.InstallRunbookReporter(reporterFunc(func(_ context.Context, sessionId string, outcome runbook.Outcome) error {
		return report(reportKeyId, sessionId, outcome)
	}))
	t.Cleanup(func() { sshworker.InstallRunbookReporter(nil) })
	encrypt := func(ctx context.Context, _ string, m proto.Message) ([]byte, error) {
		info, err := types.LoadNodeInformation(ctx, storage, keyId)
		if err != nil {
			return nil, err
		}
		return nodeenrollment.EncryptMessage(ctx, m, info)
	}
	decrypt := func(ctx context.Context, from []byte, to proto.Message) error {
		return nodeenrollment.DecryptMessage(ctx, from, creds, to)
	}
	addr, hostKey, requests := runbookTarget(t)
	stored, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_UsernamePassword{
		UsernamePassword: &pbs.UsernamePassword{Username: e2eUser, Password: e2ePassword},
	}})
	require.NoError(t, err)
	info := SshTargetInfo{
		TargetId: composed.TargetId, UpstreamAddress: addr, Features: SshFeaturesEnabled, InjectionRequired: true,
		PinnedHostKeys: []string{string(ssh.MarshalAuthorizedKey(hostKey.PublicKey()))},
		Expiration:     time.Now().Add(time.Hour),
	}
	base := NewSshProtocolContext(staticSshLookup{info}, sshInjection{
		credentials: func(context.Context, string) ([]session.Credential, error) {
			return []session.Credential{append(session.Credential(nil), stored...)}, nil
		},
		encrypt: func(ctx context.Context, _ string, plaintext []byte) ([]byte, error) {
			return encryptForNode(ctx, storage, keyId, plaintext)
		},
	})
	hook := newRunbookProtocolContext(sess, base, starter, fetcher, encrypt)
	req := &pbs.AuthorizeConnectionRequest{SessionId: sid, WorkerId: workerId, SshCredentialInjectionSupported: true}
	authorize := func(h SshProtocolContextFunc) (*anypb.Any, error) {
		return h(ctx, nil, nil, nil, req, nil, "sc_1234567890", nil)
	}

	// A session nobody asked a run of is served as before.
	pc, err := authorize(hook)
	require.NoError(t, err)
	assert.True(t, pc.MessageIs(&pbs.SshSessionInput{}))

	id, err := service.Request(ctx, runrequest.Request{
		UserID: composed.UserId, RunbookID: def.Id, SessionID: sid,
		Params: map[string]string{"SERVICE": "canaryvalue"}, TTL: time.Hour,
	})
	require.NoError(t, err)
	pc, err = authorize(hook)
	require.Error(t, err, "not approved")
	assert.Nil(t, pc, "a session with a run is never given an ordinary one")
	_, err = service.Show(ctx, approver, id)
	require.NoError(t, err)
	require.NoError(t, service.Decide(ctx, approver, id, true))

	// What can not run the script leaves the approval unused.
	for name, h := range map[string]SshProtocolContextFunc{
		"plain relay": newRunbookProtocolContext(sess, NewSshProtocolContext(staticSshLookup{SshTargetInfo{Features: SshFeaturesDisabled}}), starter, fetcher, encrypt),
		"no base":     newRunbookProtocolContext(sess, NewSshProtocolContext(nil), starter, fetcher, encrypt),
		"no encrypt":  newRunbookProtocolContext(sess, base, starter, fetcher, nil),
	} {
		pc, err := authorize(h)
		require.Error(t, err, name)
		assert.Nil(t, pc, name)
	}

	pc, err = authorize(hook)
	require.NoError(t, err)
	require.True(t, pc.MessageIs(&pbs.SshRunbookSessionInput{}))
	assert.NotContains(t, string(pc.GetValue()), "canaryvalue")

	cfg, opts, err := sshworker.DecodeSessionInput(ctx, decrypt, pc)
	require.NoError(t, err)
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
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User: "anyone", HostKeyCallback: ssh.FixedHostKey(cfg.ClientHostKey.PublicKey()), Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	s, err := client.NewSession()
	require.NoError(t, err)
	out, err := s.Output(sessiongate.Command)
	require.NoError(t, err)
	assert.Equal(t, "ran\n", string(out))
	_, err = client.NewSession()
	assert.Error(t, err, "one channel only")
	require.NoError(t, client.Close())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not end")
	}
	assert.Equal(t, []string{"env RB_SERVICE=canaryvalue", "exec " + string(script)}, requests())

	// How the run ended is recorded once, and only for the worker it was sent
	// to.
	finished := func() (out []runbook.Event) {
		for _, ev := range events.events {
			if ev.Type == runbook.EventRunFinished {
				out = append(out, ev)
			}
		}
		return out
	}
	require.Len(t, finished(), 1)
	got := finished()[0]
	assert.Equal(t, runbook.OutcomeSuccess, got.Outcome)
	assert.Equal(t, sid, got.SessionId)
	assert.Equal(t, sha, got.CommitSHA)
	assert.Equal(t, composed.UserId, got.PrincipalId)
	assert.Equal(t, []string{"SERVICE"}, got.ParamNames)
	require.NoError(t, report(reportKeyId, sid, runbook.OutcomeFailure), "a repeated report is accepted")
	assert.Len(t, finished(), 1, "and records nothing")
	assert.Equal(t, codes.PermissionDenied, status.Code(report(otherKeyId, sid, runbook.OutcomeSuccess)), "another worker")
	assert.Equal(t, codes.PermissionDenied, status.Code(report("", sid, runbook.OutcomeSuccess)), "no worker")
	assert.Equal(t, codes.PermissionDenied, status.Code(report(reportKeyId, "s_missing", runbook.OutcomeSuccess)), "no run")
	assert.Equal(t, codes.PermissionDenied, status.Code(report(reportKeyId, sid, "done")), "unknown outcome")

	// An event that can not be written leaves the run to be reported again.
	_, err = rw.Exec(ctx, "delete from runbook_run_finish", nil)
	require.NoError(t, err)
	events.err = fmt.Errorf("down")
	assert.Equal(t, codes.Internal, status.Code(report(reportKeyId, sid, runbook.OutcomeUnknown)))
	events.err = nil
	require.NoError(t, report(reportKeyId, sid, runbook.OutcomeUnknown))
	require.Len(t, finished(), 2)
	assert.Equal(t, runbook.OutcomeUnknown, finished()[1].Outcome)

	pc, err = authorize(hook)
	require.Error(t, err, "a run happens once")
	assert.Nil(t, pc)
	assert.Contains(t, events.types, runbook.EventRunStarted)
	assert.Equal(t, runbook.EventRunRejected, events.types[len(events.types)-1])
}
