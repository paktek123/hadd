// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/dbinput"
	pgrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/relay"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionguard"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/dbaudit/queryevent"
	"github.com/paktek123/hadd/internal/event"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const connId = "sc_1234567890"

// testContext returns a context with an eventer, and the directory its events
// are written to.
func testContext(t *testing.T, auditEnabled bool) (context.Context, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "events")
	e, err := event.NewEventer(hclog.NewNullLogger(), new(sync.Mutex), "test", event.EventerConfig{
		AuditEnabled: auditEnabled,
		Sinks: []*event.SinkConfig{{
			Name: "file", Type: event.FileSink, Format: event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: dir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	})
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	return ctx, dir
}

func sessionInput(t *testing.T, sessionId, protocol string) *anypb.Any {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	require.NoError(t, err)
	cred, err := proto.Marshal(&services.DatabaseInjectedCredential{Username: "app", Password: "secret-value"})
	require.NoError(t, err)
	a, err := anypb.New(&services.DatabaseSessionInput{
		SessionId: sessionId, ConnectionId: connId, TargetId: "tpg_1234567890", Protocol: protocol,
		UpstreamAddress: "db.example.com:5432", UpstreamServerName: "db.example.com",
		UpstreamCaPem:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Expiration:         timestamppb.New(time.Now().Add(time.Hour)),
		InjectedCredential: cred,
	})
	require.NoError(t, err)
	return a
}

func decrypt(_ context.Context, b []byte, m proto.Message) error { return proto.Unmarshal(b, m) }

// testDialer dials a listener that accepts and holds connections, and counts
// the calls.
func testDialer(t *testing.T) (*proxy.ProxyDialer, *int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	dials := new(int)
	pd, err := proxy.NewProxyDialer(context.Background(), func(...proxy.Option) (net.Conn, error) {
		*dials++
		return net.Dial("tcp", l.Addr().String())
	})
	require.NoError(t, err)
	return pd, dials
}

func call(t *testing.T, ctx context.Context, handler proxy.Handler, pd *proxy.ProxyDialer, sessionId, protocol string) (proxy.ProxyConnFn, net.Conn, error) {
	t.Helper()
	client, worker := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	fn, err := handler(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, sessionId, protocol), nil)
	return fn, client, err
}

func closed(t *testing.T, c net.Conn) bool {
	t.Helper()
	// Fails when the other end is closed already, and then the read returns.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err == io.EOF
}

func TestHandler_AuditDisabled(t *testing.T) {
	ctx, _ := testContext(t, false)
	pd, dials := testDialer(t)

	fn, client, err := call(t, ctx, New(Config{}).Postgres(), pd, "s_1234567890", "postgres")
	assert.ErrorIs(t, err, queryevent.ErrAuditDisabled)
	assert.Nil(t, fn)
	assert.True(t, closed(t, client))
	assert.Zero(t, *dials, "a refused session must not reach the server")

	fn, _, err = call(t, ctx, New(Config{AllowUnaudited: true}).Postgres(), pd, "s_1234567890", "postgres")
	require.NoError(t, err)
	assert.NotNil(t, fn)
	assert.Equal(t, 1, *dials)
}

func TestHandler_Refused(t *testing.T) {
	ctx, _ := testContext(t, true)
	pd, dials := testDialer(t)
	h := New(Config{})

	_, client, err := call(t, ctx, h.MySQL(), pd, "s_1234567890", "postgres")
	assert.Error(t, err)
	assert.True(t, closed(t, client))

	client, worker := net.Pipe()
	_, err = h.Postgres()(ctx, ctx, decrypt, worker, pd, connId, nil, nil)
	assert.Error(t, err)
	assert.True(t, closed(t, client))
	assert.Zero(t, *dials)
}

// A failed audit write closes the other connections of the session and refuses
// new ones, whether or not unaudited sessions are allowed.
func TestHandler_AuditFailureEndsSession(t *testing.T) {
	for _, allow := range []bool{false, true} {
		ctx, dir := testContext(t, true)
		pd, _ := testDialer(t)
		h := New(Config{AllowUnaudited: allow})
		record, err := queryaudit.New("s_1234567890", connId, queryaudit.Postgres, queryaudit.CommandQuery, "select 1", "")
		require.NoError(t, err)

		started, fail := make(chan struct{}), make(chan struct{})
		var mu sync.Mutex
		var n int
		h.postgres = func(ctx context.Context, client net.Conn, _ *dbinput.Input, _ inspection, _ func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
			defer client.Close()
			mu.Lock()
			n++
			first := n == 1
			mu.Unlock()
			started <- struct{}{}
			if first {
				<-ctx.Done()
				return ctx.Err()
			}
			<-fail
			if audit(ctx, record) != nil {
				return pgrelay.ErrAudit
			}
			return nil
		}

		idle, idleClient, err := call(t, ctx, h.Postgres(), pd, "s_1234567890", "postgres")
		require.NoError(t, err)
		idleDone := make(chan struct{})
		go func() { idle(); close(idleDone) }()
		<-started

		failing, _, err := call(t, ctx, h.Postgres(), pd, "s_1234567890", "postgres")
		require.NoError(t, err)
		go failing()
		<-started

		// Make the sink fail.
		require.NoError(t, os.RemoveAll(dir))
		require.NoError(t, os.WriteFile(dir, nil, 0o600))
		close(fail)

		select {
		case <-idleDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the other connection was not ended")
		}
		assert.True(t, closed(t, idleClient))
		_, _, err = call(t, ctx, h.Postgres(), pd, "s_1234567890", "postgres")
		assert.ErrorIs(t, err, errSessionOver)
		_, _, err = call(t, ctx, h.Postgres(), pd, "s_0987654321", "postgres")
		assert.NoError(t, err, "other sessions continue")
	}
}

// The real relay refuses a client that does not speak the protocol, and the
// connection made for it is closed.
func TestHandler_Relay(t *testing.T) {
	ctx, _ := testContext(t, true)
	pd, _ := testDialer(t)
	for protocol, handler := range map[string]proxy.Handler{"postgres": New(Config{}).Postgres(), "mysql": New(Config{}).MySQL(), "mssql": New(Config{}).MSSQL()} {
		fn, client, err := call(t, ctx, handler, pd, "s_1234567890", protocol)
		require.NoError(t, err)
		done := make(chan struct{})
		go func() { fn(); close(done) }()
		go func() {
			_, _ = client.Write(make([]byte, 8))
			_ = client.Close()
		}()
		go func() { _, _ = io.Copy(io.Discard, client) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the relay did not end", protocol)
		}
	}
}

// The redis handler does not mask, and refuses a guardrail set it cannot
// verify.
func TestHandler_RedisRefusesRuleSets(t *testing.T) {
	guard := &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_GUARDRAILS}
	for name, sets := range map[string][]*services.SessionRuleSet{
		"masking":                 {{Kind: services.SessionRuleSet_KIND_MASKING}},
		"unverifiable guardrails": {guard},
		"two sets":                {guard, guard},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, _ := testContext(t, true)
			pd, dials := testDialer(t)
			client, worker := net.Pipe()
			_, err := New(Config{}).Redis()(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, "s_1234567890", "redis"), nil,
				proxy.WithSessionRuleSets(&services.SessionRuleSets{RuleSets: sets}))
			if name == "unverifiable guardrails" {
				assert.Error(t, err)
			} else {
				assert.ErrorIs(t, err, errRefused)
			}
			assert.True(t, closed(t, client))
			assert.Zero(t, *dials)
		})
	}
}

// A redis session with guardrail rules gives its relay the check, and puts a
// blocked command on record without its text.
func TestHandler_RedisGuardrails(t *testing.T) {
	events := &guardrails.RecordingEmitter{}
	sessionguard.InstallEmitter(events)
	t.Cleanup(func() { sessionguard.InstallEmitter(nil) })
	ctx, dir := testContext(t, true)
	pd, _ := testDialer(t)
	h := New(Config{})
	var blocked bool
	h.redis = func(ctx context.Context, client net.Conn, _ *dbinput.Input, inspect inspection, _ func(context.Context) (net.Conn, error), _ func(context.Context, queryaudit.Record) error) error {
		defer client.Close()
		if inspect.check == nil || inspect.uninspected == nil {
			return errRefused
		}
		_, blocked = inspect.check(ctx, []byte(`set "drop-key" "v"`), true)
		return nil
	}
	client, worker := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	fn, err := h.Redis()(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, "s_1234567890", "redis"), nil,
		guardrailSets(t), proxy.WithSessionPrincipalId("u_1234567890"))
	require.NoError(t, err)
	fn()
	assert.True(t, blocked)
	require.Len(t, events.Events(), 1)
	log, err := os.ReadFile(filepath.Join(dir, "events.log"))
	require.NoError(t, err)
	assert.Contains(t, string(log), `"rule_id":"no-drop"`)
	assert.NotContains(t, string(log), "drop-key")
}

// The registered handlers refuse unaudited sessions until the operator allows
// them.
func TestConfigure(t *testing.T) {
	t.Cleanup(func() { Configure(Config{}) })
	ctx, _ := testContext(t, false)
	for _, name := range []string{proxy.PostgresHandlerName, proxy.MysqlHandlerName, proxy.MongodbHandlerName, proxy.RedisHandlerName, proxy.MssqlHandlerName} {
		handler, err := proxy.LookupHandler(name)
		require.NoError(t, err)
		protocol := name

		Configure(Config{})
		pd, dials := testDialer(t)
		_, _, err = call(t, ctx, handler, pd, "s_1234567890", protocol)
		assert.ErrorIs(t, err, queryevent.ErrAuditDisabled)
		assert.Zero(t, *dials)

		Configure(Config{AllowUnaudited: true})
		_, _, err = call(t, ctx, handler, pd, "s_1234567890", protocol)
		assert.NoError(t, err)
	}
}

// The SQL Server relay applies guardrail rules only, so a session with masking
// rules, or with a guardrail set that can not be verified, is refused.
func TestHandler_MssqlRuleSets(t *testing.T) {
	ctx, _ := testContext(t, true)
	pd, dials := testDialer(t)
	for _, kind := range []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS} {
		client, worker := net.Pipe()
		sets := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{Kind: kind}}}
		_, err := New(Config{}).MSSQL()(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, "s_1234567890", "mssql"), nil,
			proxy.WithSessionRuleSets(sets))
		assert.ErrorContains(t, err, "refused")
		assert.True(t, closed(t, client))
	}
	assert.Zero(t, *dials)
}
