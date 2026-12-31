// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailflow_test runs commands that wait for another user's
// approval through a controller and a worker.
package guardrailflow_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/credentials"
	"github.com/paktek123/hadd/api/credentialstores"
	"github.com/paktek123/hadd/api/guardrailreviews"
	"github.com/paktek123/hadd/api/guardrailrules"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	"github.com/paktek123/hadd/internal/daemon/worker"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// upstream is an ssh server that notes every exec request and answers "ran".
type upstream struct {
	mu  sync.Mutex
	ran []string
}

func (u *upstream) commands() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.ran...)
}

func (u *upstream) start(t *testing.T, hostKey ssh.Signer) *net.TCPAddr {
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
					var cmd struct{ Command string }
					isExec := r.Type == "exec" && ssh.Unmarshal(r.Payload, &cmd) == nil
					if isExec {
						u.mu.Lock()
						u.ran = append(u.ran, cmd.Command)
						u.mu.Unlock()
					}
					_ = r.Reply(isExec, nil)
					if isExec {
						_, _ = io.WriteString(ch, "ran\n")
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
	return l.Addr().(*net.TCPAddr)
}

// env is a controller, a worker and a session on an ssh target whose commands
// another user can approve.
type env struct {
	server  *upstream
	target  *targets.TargetCreateResult
	reviews *guardrailreviews.Client
	admin   *guardrailreviews.Client
	run     func(cmd string) error
	pending func() *guardrailreviews.Review
	// session opens another hadd session on the target. Its function runs a
	// command and returns the error output.
	session func() func(cmd string) (string, error)
	// connect opens a new session.
	connect func() func(string) error
	// roles is the administrator's client, and approver that of the other
	// user, whose id is approverId.
	roles      *roles.Client
	approver   *api.Client
	approverId string
	// db is the database of the controller. try opens a new session and runs
	// a command in it, and returns why it could not.
	db  *db.DB
	try func(cmd string) error
}

// start builds an env under the rules of sets. installed runs once the worker
// is up.
func start(t *testing.T, sets *config.RuleSetsConfig, installed func(), configure ...func(controller, worker *config.Config)) env {
	t.Helper()
	ctx := t.Context()
	logger := hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error})
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.RuleSets = sets
	workerConf, err := config.DevWorker()
	require.NoError(t, err)
	for _, f := range configure {
		f(conf, workerConf)
	}
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		WorkerRPCGracePeriod:   helper.DefaultControllerRPCGracePeriod,
	})
	helper.ExpectWorkers(t, c1)
	workerConf.Worker.Name = "w1"
	// A worker without a model is given no session that needs the analyzer.
	// installed replaces the client it builds, so nothing is called.
	if sets != nil && sets.Analyzer != nil {
		t.Setenv("HADD_TEST_MODEL_KEY", "test-key")
		workerConf.AnalyzerModel = &config.AnalyzerModel{ApiKey: "env://HADD_TEST_MODEL_KEY"}
	}
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Config:           workerConf,
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, c1, w1)
	installed()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostKey, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	server := &upstream{}
	addr := server.start(t, hostKey)

	// admin runs the commands.
	admin := c1.Client()
	admin.SetToken(c1.Token().Token)
	tcl := targets.NewClient(admin)
	target, err := tcl.Create(ctx, "ssh", "p_1234567890",
		targets.WithName("reviewed"), targets.WithAddress("127.0.0.1"),
		targets.WithSshTargetDefaultPort(uint32(addr.Port)),
		targets.WithSshTargetHostKeyPolicyKeys([]string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey.PublicKey())))}))
	require.NoError(t, err)
	cstore, err := credentialstores.NewClient(admin).Create(ctx, "static", "p_1234567890")
	require.NoError(t, err)
	cred, err := credentials.NewClient(admin).Create(ctx, "username_password", cstore.Item.Id,
		credentials.WithUsernamePasswordCredentialUsername("reviewed-user"),
		credentials.WithUsernamePasswordCredentialPassword("test-password"))
	require.NoError(t, err)
	_, err = tcl.AddCredentialSources(ctx, target.Item.Id, target.Item.Version,
		targets.WithInjectedApplicationCredentialSourceIds([]string{cred.Item.Id}))
	require.NoError(t, err)

	// Another user approves them.
	other := c1.UnprivilegedToken()
	rc := roles.NewClient(admin)
	role, err := rc.Create(ctx, "p_1234567890", roles.WithName("reviewers"))
	require.NoError(t, err)
	withPrincipals, err := rc.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{other.UserId})
	require.NoError(t, err)
	_, err = rc.AddGrants(ctx, role.Item.Id, withPrincipals.Item.Version, []string{
		"type=guardrail-review;actions=list",
		"ids=*;type=guardrail-review;actions=read,approve,deny",
	})
	require.NoError(t, err)
	approver := admin.Clone()
	approver.SetToken(other.Token)
	reviews := guardrailreviews.NewClient(approver)

	// open opens another hadd session on the target.
	open := func() (*ssh.Client, error) {
		t.Helper()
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
		client, err := ssh.Dial("tcp", local, &ssh.ClientConfig{
			User:            "ignored",
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
		})
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = client.Close() })
		return client, nil
	}
	dial := func() *ssh.Client {
		t.Helper()
		client, err := open()
		require.NoError(t, err)
		return client
	}
	try := func(cmd string) error {
		t.Helper()
		client, err := open()
		if err != nil {
			return err
		}
		session, err := client.NewSession()
		if err != nil {
			return err
		}
		_, err = session.Output(cmd)
		return err
	}
	// connect opens a session on the target and returns a function that runs
	// a command in it. A session has the rules of the time it was created.
	connect := func() func(string) error {
		t.Helper()
		client := dial()
		return func(cmd string) error {
			t.Helper()
			session, err := client.NewSession()
			require.NoError(t, err)
			_, err = session.Output(cmd)
			return err
		}
	}
	another := func() func(cmd string) (string, error) {
		t.Helper()
		client := dial()
		return func(cmd string) (string, error) {
			t.Helper()
			session, err := client.NewSession()
			require.NoError(t, err)
			var stderr bytes.Buffer
			session.Stderr = &stderr
			err = session.Run(cmd)
			return stderr.String(), err
		}
	}
	run := connect()
	pending := func() *guardrailreviews.Review {
		t.Helper()
		list, err := reviews.List(ctx, "p_1234567890")
		require.NoError(t, err)
		require.Len(t, list.Items, 1)
		return list.Items[0]
	}

	return env{
		server: server, target: target, reviews: reviews, admin: guardrailreviews.NewClient(admin), run: run, pending: pending,
		session: another, connect: connect, roles: rc, approver: approver, approverId: other.UserId,
		db: c1.DbConn(), try: try,
	}
}

func TestRequireReview(t *testing.T) {
	ctx := t.Context()
	e := start(t, &config.RuleSetsConfig{Guardrails: &config.GuardrailRules{
		RequiredFor: "all-targets",
		Rules: []rulesource.GuardrailStanza{{
			Id:        "review-restart",
			Match:     "prefix",
			Pattern:   "restart",
			Action:    "require_review",
			AppliesTo: rulesource.StanzaSelectors{AllTargets: true},
		}},
	}}, func() {})
	server, target, reviews, run, pending := e.server, e.target, e.reviews, e.run, e.pending

	// A command no rule matches runs.
	require.NoError(t, run("uptime"))

	// A matched one is held, and never reaches the target.
	require.Error(t, run("restart app"))
	assert.Equal(t, []string{"uptime"}, server.commands())
	review := pending()
	assert.Equal(t, "review-restart", review.RuleId)
	assert.Equal(t, target.Item.Id, review.TargetId)
	shown, err := reviews.Read(ctx, review.Id)
	require.NoError(t, err)
	assert.Equal(t, "restart app", shown.Item.Command)
	// The requester cannot approve their own command.
	_, err = e.admin.Approve(ctx, review.Id)
	require.Error(t, err)
	require.Error(t, run("restart app"))

	// Only the review of an analyzer rule can cover a blocked command.
	_, err = reviews.Approve(ctx, review.Id, guardrailreviews.WithRunEvenIfBlocked())
	require.ErrorContains(t, err, "analyzer rules only")
	require.Error(t, run("restart app"), "nothing was approved")

	// The approval covers this command once.
	_, err = reviews.Approve(ctx, review.Id)
	require.NoError(t, err)
	require.Error(t, run("restart app --force"), "another command is not approved")
	require.NoError(t, run("restart app"))
	require.Error(t, run("restart app"), "an approval is used once")
	assert.Equal(t, []string{"uptime", "restart app"}, server.commands())

	// A denied command does not run. The list holds the review of the
	// --force command too.
	list, err := reviews.List(ctx, "p_1234567890")
	require.NoError(t, err)
	require.Len(t, list.Items, 2)
	for _, r := range list.Items {
		_, err = reviews.Deny(ctx, r.Id)
		require.NoError(t, err)
	}
	require.Error(t, run("restart app"))
	assert.Equal(t, []string{"uptime", "restart app"}, server.commands())
}

// shiftingModel rates a "drop" command high, until it is told to rate it
// otherwise.
type shiftingModel struct {
	mu   sync.Mutex
	drop aianalyzer.Level
	down bool
}

func (m *shiftingModel) set(drop aianalyzer.Level, down bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.drop, m.down = drop, down
}

func (m *shiftingModel) Classify(_ context.Context, s string) (aianalyzer.Level, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return "", errors.New("model down")
	}
	if strings.Contains(s, "drop") {
		return m.drop, nil
	}
	return aianalyzer.LevelLow, nil
}

type discardAnalyzerEvents struct{}

func (discardAnalyzerEvents) Audit(context.Context, aianalyzer.Event) error { return nil }

func TestAnalyzerRequireApproval(t *testing.T) {
	ctx := t.Context()
	model := &shiftingModel{drop: aianalyzer.LevelHigh}
	t.Cleanup(func() { sshproxy.InstallAnalyzer(nil, nil) })
	e := start(t, &config.RuleSetsConfig{Analyzer: []rulesource.AnalyzerStanza{{
		Id:            "hold",
		AllTargets:    true,
		AllStatements: true,
		Low:           "allow",
		Medium:        "block",
		High:          "require_approval",
	}}}, func() { sshproxy.InstallAnalyzer(model, discardAnalyzerEvents{}) })

	require.NoError(t, e.run("uptime"))
	require.Error(t, e.run("drop cache"))
	review := e.pending()
	assert.Equal(t, "analyzer:hold", review.RuleId)
	assert.Equal(t, e.target.Item.Id, review.TargetId)
	shown, err := e.reviews.Read(ctx, review.Id)
	require.NoError(t, err)
	assert.Equal(t, "drop cache", shown.Item.Command)
	_, err = e.admin.Approve(ctx, review.Id)
	require.Error(t, err)

	_, err = e.reviews.Approve(ctx, review.Id)
	require.NoError(t, err)
	require.NoError(t, e.run("drop cache"))
	require.Error(t, e.run("drop cache"), "an approval is used once")
	assert.Equal(t, []string{"uptime", "drop cache"}, e.server.commands())

	// A new session is rated anew: the worker keeps the rating of a command
	// for the session that asked.
	approveWhileHeld := func(cmd string, opt ...guardrailreviews.ApproveOption) (run func(string) (string, error)) {
		t.Helper()
		model.set(aianalyzer.LevelHigh, false)
		require.Error(t, e.run(cmd))
		list, err := e.reviews.List(ctx, "p_1234567890")
		require.NoError(t, err)
		for _, r := range list.Items {
			shown, err := e.reviews.Read(ctx, r.Id)
			require.NoError(t, err)
			if shown.Item.Command == cmd {
				_, err = e.reviews.Approve(ctx, r.Id, opt...)
				require.NoError(t, err)
			}
		}
		return e.session()
	}

	// Rated block on the retry: refused, and it runs only when the approver
	// said it runs even then.
	next := approveWhileHeld("drop one")
	model.set(aianalyzer.LevelMedium, false)
	_, err = next("drop one")
	require.Error(t, err)
	next = approveWhileHeld("drop two", guardrailreviews.WithRunEvenIfBlocked())
	model.set(aianalyzer.LevelMedium, false)
	_, err = next("drop two")
	require.NoError(t, err)

	// Not rated on the retry: it runs, and the user is warned.
	next = approveWhileHeld("drop three")
	model.set("", true)
	warning, err := next("drop three")
	require.NoError(t, err)
	assert.Contains(t, warning, "could not be rated")
	assert.Equal(t, []string{"uptime", "drop cache", "drop two", "drop three"}, e.server.commands())
}

// A rule stored through the API holds a command as a configured one does.
func TestStoredRuleRequireReview(t *testing.T) {
	ctx := t.Context()
	// No rules in the configuration.
	e := start(t, nil, func() {})

	editors, err := e.roles.Create(ctx, "p_1234567890", roles.WithName("rule-editors"))
	require.NoError(t, err)
	added, err := e.roles.AddPrincipals(ctx, editors.Item.Id, editors.Item.Version, []string{e.approverId})
	require.NoError(t, err)
	_, err = e.roles.AddGrants(ctx, editors.Item.Id, added.Item.Version, []string{"type=guardrail-rule;actions=create,list"})
	require.NoError(t, err)
	rule, err := guardrailrules.NewClient(e.approver).Create(ctx, &guardrailrules.Rule{
		ScopeId: "p_1234567890", Name: "review-reload", MatchKind: "prefix", Pattern: "reload",
		Action: "require_review", TargetIds: []string{e.target.Item.Id}, Enabled: true,
	})
	require.NoError(t, err)

	// The rule is part of sessions created after it.
	run := e.connect()
	require.Error(t, run("reload app"))
	assert.Empty(t, e.server.commands())
	review := e.pending()
	assert.Equal(t, rule.Item.Id, review.RuleId)
	_, err = e.reviews.Approve(ctx, review.Id)
	require.NoError(t, err)
	require.NoError(t, run("reload app"))
	require.Error(t, run("reload app"), "an approval is used once")
	assert.Equal(t, []string{"reload app"}, e.server.commands())
}
