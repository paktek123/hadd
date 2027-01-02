// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/cancel"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type records struct {
	mu   sync.Mutex
	got  []string
	sent []string
	fail bool
	// failResults refuses only the records written after a statement was sent.
	failResults bool
}

func (r *records) write(_ context.Context, q queryaudit.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("sink is down")
	}
	if q.Outcome == queryaudit.OutcomeSent {
		r.sent = append(r.sent, q.Command+" "+q.Verb)
		return nil
	}
	if r.failResults {
		return errors.New("sink is down")
	}
	r.got = append(r.got, q.Command+" "+q.Verb+" "+q.Outcome+" "+q.ErrorCode)
	return nil
}

// fakeServer logs the relay in over TLS and answers each client message with
// what script returns.
func fakeServer(t *testing.T, conn net.Conn, cfg *tls.Config, script func(pgproto3.FrontendMessage) []pgproto3.BackendMessage) {
	defer conn.Close()
	req := make([]byte, 8)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if _, err := conn.Write([]byte{'S'}); err != nil {
		return
	}
	tc := tls.Server(conn, cfg)
	be := pgproto3.NewBackend(tc, tc)
	start, err := be.ReceiveStartupMessage()
	if err != nil {
		return
	}
	s := start.(*pgproto3.StartupMessage)
	assert.Equal(t, map[string]string{"user": "injected", "database": "app", "application_name": "psql"}, s.Parameters)
	send := func(msgs ...pgproto3.BackendMessage) bool {
		for _, m := range msgs {
			be.Send(m)
		}
		return be.Flush() == nil
	}
	// MD5 keeps the fake small.
	if !send(&pgproto3.AuthenticationMD5Password{}) {
		return
	}
	require.NoError(t, be.SetAuthType(pgproto3.AuthTypeMD5Password))
	if _, err := be.Receive(); err != nil {
		return
	}
	if !send(&pgproto3.AuthenticationOk{}, &pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{1, 2, 3, 4}},
		&pgproto3.ReadyForQuery{TxStatus: 'I'}) {
		return
	}
	for {
		m, err := be.Receive()
		if err != nil {
			return
		}
		if _, ok := m.(*pgproto3.Terminate); ok {
			return
		}
		if !send(script(m)...) {
			return
		}
	}
}

var ready = &pgproto3.ReadyForQuery{TxStatus: 'I'}

func failed(code string) *pgproto3.ErrorResponse {
	return &pgproto3.ErrorResponse{Severity: "ERROR", Code: code, Message: "CANARY"}
}

// start runs Serve against a fake server and returns the client after the
// greeting.
func start(t *testing.T, rec *records, script func(pgproto3.FrontendMessage) []pgproto3.BackendMessage, change ...func(*Config)) (*pgproto3.Frontend, net.Conn, chan error) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	client, inner := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	cfg := Config{
		SessionId: "s_1", ConnectionId: "sc_1", User: "injected", Password: "fake-password",
		CAPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		ServerName: "example.com", AllowMD5: true,
		Audit: rec.write, Cancels: &cancel.Registry{},
		Dial: func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go fakeServer(t, b, srv.TLS, script)
			return a, nil
		},
	}
	for _, c := range change {
		c(&cfg)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(context.Background(), inner, cfg) }()
	fe := pgproto3.NewFrontend(client, client)
	fe.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersion30, Parameters: map[string]string{
		"user": "someone", "database": "app", "application_name": "psql",
	}})
	require.NoError(t, fe.Flush())
	until(t, fe, 'Z')
	return fe, client, done
}

// until reads messages up to one of the wanted kind.
func until(t *testing.T, fe *pgproto3.Frontend, kind byte) {
	for {
		m, err := fe.Receive()
		require.NoError(t, err)
		switch m.(type) {
		case *pgproto3.ReadyForQuery:
			if kind == 'Z' {
				return
			}
		}
	}
}

func TestServe(t *testing.T) {
	t.Parallel()
	rec := &records{}
	var failing bool
	fe, _, done := start(t, rec, func(m pgproto3.FrontendMessage) []pgproto3.BackendMessage {
		switch v := m.(type) {
		case *pgproto3.Query:
			if v.String == "drop table missing" {
				return []pgproto3.BackendMessage{failed("42P01"), ready}
			}
			return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}, ready}
		case *pgproto3.Parse:
			if failing {
				return nil
			}
			if v.Query == "select rejected" {
				failing = true
				return []pgproto3.BackendMessage{failed("42P05")}
			}
			return []pgproto3.BackendMessage{&pgproto3.ParseComplete{}}
		case *pgproto3.Bind:
			if failing {
				return nil
			}
			return []pgproto3.BackendMessage{&pgproto3.BindComplete{}}
		case *pgproto3.Execute:
			if failing {
				return nil
			}
			return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("DELETE 1")}}
		case *pgproto3.Sync:
			failing = false
			return []pgproto3.BackendMessage{ready}
		}
		return nil
	})
	round := func(msgs ...pgproto3.FrontendMessage) {
		for _, m := range msgs {
			fe.Send(m)
		}
		// The pipe has no buffer, so read while writing.
		flushed := make(chan error, 1)
		go func() { flushed <- fe.Flush() }()
		until(t, fe, 'Z')
		require.NoError(t, <-flushed)
	}
	round(&pgproto3.Query{String: "select 'CANARY'"})
	round(&pgproto3.Query{String: "drop table missing"})
	round(&pgproto3.Parse{Name: "s", Query: "delete from t"}, &pgproto3.Sync{})
	// A rejected Parse of the same name must not change what runs.
	round(&pgproto3.Parse{Name: "s", Query: "select rejected"}, &pgproto3.Sync{})
	round(&pgproto3.Bind{PreparedStatement: "s"}, &pgproto3.Execute{}, &pgproto3.Sync{})
	round(&pgproto3.Parse{Query: "select rejected"}, &pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{})
	round(&pgproto3.Query{String: "show x"})
	fe.Send(&pgproto3.Terminate{})
	require.NoError(t, fe.Flush())
	require.NoError(t, <-done)
	assert.Equal(t, []string{
		"query select ok ",
		"query drop error 42P01",
		"prepare delete ok ",
		"prepare select error 42P05",
		"execute delete ok ",
		"prepare select error 42P05",
		"execute other error 42P05",
		"query show ok ",
	}, rec.got)
}

// A client must not be able to move one statement's outcome to another by
// making the relay lose step with the server.
func TestServe_KeepsStepWithServer(t *testing.T) {
	t.Parallel()
	rec := &records{}
	var skipping bool
	fe, _, done := start(t, rec, func(m pgproto3.FrontendMessage) []pgproto3.BackendMessage {
		switch v := m.(type) {
		case *pgproto3.Describe:
			skipping = true
			return []pgproto3.BackendMessage{failed("26000")}
		case *pgproto3.Query:
			switch {
			case skipping:
				return nil
			case v.String == "copy t from stdin":
				return []pgproto3.BackendMessage{&pgproto3.CopyInResponse{}}
			case v.String == "select * from missing":
				return []pgproto3.BackendMessage{failed("42P01"), ready}
			}
			return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("DELETE 1")}, ready}
		case *pgproto3.CopyDone:
			return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("COPY 0")}, ready}
		case *pgproto3.Sync:
			// Ignored during a copy, which only follows the skipped cycle.
			if !skipping {
				return nil
			}
			skipping = false
			return []pgproto3.BackendMessage{ready}
		}
		return nil
	})
	send := func(msgs ...pgproto3.FrontendMessage) {
		for _, m := range msgs {
			fe.Send(m)
		}
		require.NoError(t, fe.Flush())
	}
	receive := func() pgproto3.BackendMessage {
		m, err := fe.Receive()
		require.NoError(t, err)
		return m
	}
	query := func(q string) {
		send(&pgproto3.Query{String: q})
		until(t, fe, 'Z')
	}

	send(&pgproto3.Describe{ObjectType: 'S', Name: "nope"}, &pgproto3.Flush{})
	require.IsType(t, &pgproto3.ErrorResponse{}, receive())
	send(&pgproto3.Query{String: "select 1"}, &pgproto3.Sync{})
	until(t, fe, 'Z')
	query("delete from t")

	send(&pgproto3.Query{String: "copy t from stdin"})
	require.IsType(t, &pgproto3.CopyInResponse{}, receive())
	send(&pgproto3.CopyDone{})
	until(t, fe, 'Z')
	query("delete from t")
	query("select * from missing")

	send(&pgproto3.Query{String: "copy t from stdin"})
	require.IsType(t, &pgproto3.CopyInResponse{}, receive())
	send(&pgproto3.Sync{})
	assert.ErrorIs(t, <-done, ErrRefused)
	assert.Equal(t, []string{
		"query select error 26000",
		"query delete ok ",
		"query copy ok ",
		"query delete ok ",
		"query select error 42P01",
		"query copy error 08006",
	}, rec.got)
}

// A server that fails a copy before it reads a Sync sent ahead of the data
// answers that Sync too. The extra ReadyForQuery must not answer a later
// statement.
func TestServe_CopyFailureAfterSync(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		send []pgproto3.FrontendMessage
		want []string
	}{
		{
			name: "simple",
			send: []pgproto3.FrontendMessage{&pgproto3.Query{String: "copy t from stdin"}, &pgproto3.Sync{}},
			want: []string{"query copy error P0001"},
		},
		{
			name: "extended",
			send: []pgproto3.FrontendMessage{&pgproto3.Parse{Query: "copy t from stdin"}, &pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{}},
			want: []string{"prepare copy ok ", "execute copy error P0001"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := &records{}
			fe, _, done := start(t, rec, func(m pgproto3.FrontendMessage) []pgproto3.BackendMessage {
				switch m.(type) {
				case *pgproto3.Parse:
					return []pgproto3.BackendMessage{&pgproto3.ParseComplete{}}
				case *pgproto3.Bind:
					return []pgproto3.BackendMessage{&pgproto3.BindComplete{}}
				case *pgproto3.Sync:
					// The copy is only announced now, so that the relay has
					// the Sync before it hears of the copy.
					return []pgproto3.BackendMessage{&pgproto3.CopyInResponse{}, failed("P0001"), ready, ready}
				}
				return nil
			})
			for _, m := range tt.send {
				fe.Send(m)
			}
			flushed := make(chan error, 1)
			go func() { flushed <- fe.Flush() }()
			var sawError bool
			for {
				m, err := fe.Receive()
				if err != nil {
					break
				}
				assert.NotEqual(t, ready, m, "no ReadyForQuery may follow")
				_, isError := m.(*pgproto3.ErrorResponse)
				sawError = sawError || isError
			}
			assert.True(t, sawError, "the client must get the server's error")
			assert.ErrorIs(t, <-done, ErrRefused)
			require.NoError(t, <-flushed)
			assert.Equal(t, tt.want, rec.got)
		})
	}
}

// Once a copy has completed the server has read the Sync, so a later error in
// the same query does not end the session.
func TestServe_ErrorAfterCompletedCopy(t *testing.T) {
	t.Parallel()
	rec := &records{}
	fe, _, done := start(t, rec, func(m pgproto3.FrontendMessage) []pgproto3.BackendMessage {
		switch v := m.(type) {
		case *pgproto3.Query:
			if v.String == "select 1" {
				return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}, ready}
			}
		case *pgproto3.Sync:
			return []pgproto3.BackendMessage{&pgproto3.CopyInResponse{}}
		case *pgproto3.CopyDone:
			return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("COPY 0")}, failed("22012"), ready}
		}
		return nil
	})
	send := func(msgs ...pgproto3.FrontendMessage) {
		for _, m := range msgs {
			fe.Send(m)
		}
		require.NoError(t, fe.Flush())
	}
	send(&pgproto3.Query{String: "copy t from stdin; select 1/0"}, &pgproto3.Sync{})
	m, err := fe.Receive()
	require.NoError(t, err)
	require.IsType(t, &pgproto3.CopyInResponse{}, m)
	send(&pgproto3.CopyDone{})
	until(t, fe, 'Z')
	send(&pgproto3.Query{String: "select 1"})
	until(t, fe, 'Z')
	send(&pgproto3.Terminate{})
	require.NoError(t, <-done)
	assert.Equal(t, []string{"query copy error 22012", "query select ok "}, rec.got)
}

func TestServe_AuditFailureEndsSession(t *testing.T) {
	t.Parallel()
	fe, _, done := start(t, &records{failResults: true}, func(pgproto3.FrontendMessage) []pgproto3.BackendMessage {
		return []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}, ready}
	})
	fe.Send(&pgproto3.Query{String: "select 1"})
	require.NoError(t, fe.Flush())
	_, err := fe.Receive()
	require.NoError(t, err) // CommandComplete
	_, err = fe.Receive()
	assert.Error(t, err, "ReadyForQuery must not arrive")
	assert.ErrorIs(t, <-done, ErrAudit)
}

// A connection opened while records cannot be written must not run anything.
func TestServe_NothingRunsUnrecorded(t *testing.T) {
	t.Parallel()
	for name, msg := range map[string]pgproto3.FrontendMessage{
		"query":   &pgproto3.Query{String: "delete from t"},
		"parse":   &pgproto3.Parse{Query: "delete from t"},
		"execute": &pgproto3.Execute{},
	} {
		t.Run(name, func(t *testing.T) {
			var reached atomic.Int32
			fe, _, done := start(t, &records{fail: true}, func(pgproto3.FrontendMessage) []pgproto3.BackendMessage {
				reached.Add(1)
				return nil
			})
			fe.Send(msg)
			go func() { _ = fe.Flush() }()
			assert.ErrorIs(t, <-done, ErrAudit)
			assert.Zero(t, reached.Load(), "the server received the statement")
		})
	}
}

func TestServe_Refused(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	assert.ErrorIs(t, Serve(context.Background(), a, Config{}), ErrRefused)

	fe, _, done := start(t, &records{}, func(pgproto3.FrontendMessage) []pgproto3.BackendMessage { return nil })
	fe.Send(&pgproto3.FunctionCall{})
	go func() { _ = fe.Flush() }()
	assert.ErrorIs(t, <-done, ErrRefused)
}

// A blocked statement does not reach the server, and the client is told before
// the connection ends.
func TestServe_Guardrails(t *testing.T) {
	t.Parallel()
	check := func(c *Config) {
		c.Check = func(_ context.Context, statement []byte, _ bool) (string, bool) {
			return "Do not drop.", strings.Contains(string(statement), "drop")
		}
	}
	for name, message := range map[string]pgproto3.FrontendMessage{
		"query":               &pgproto3.Query{String: "drop table CANARY"},
		"parse":               &pgproto3.Parse{Name: "s", Query: "drop table CANARY"},
		"bind of unknown one": &pgproto3.Bind{PreparedStatement: "from-sql"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &records{}
			var mu sync.Mutex
			var reached int
			fe, client, done := start(t, rec, func(m pgproto3.FrontendMessage) []pgproto3.BackendMessage {
				mu.Lock()
				defer mu.Unlock()
				reached++
				return nil
			}, check)
			fe.Send(message)
			require.NoError(t, fe.Flush())
			m, err := fe.Receive()
			require.NoError(t, err)
			refused, ok := m.(*pgproto3.ErrorResponse)
			require.True(t, ok, "%T", m)
			assert.Equal(t, "42501", refused.Code)
			assert.Equal(t, "FATAL", refused.Severity)
			assert.NotContains(t, refused.Message, "CANARY")
			assert.ErrorIs(t, <-done, ErrBlocked)
			_ = client.Close()
			mu.Lock()
			defer mu.Unlock()
			assert.Zero(t, reached)
		})
	}
}

// A prepared statement is marked as one, so that one approval never covers
// many executions.
func TestServe_GuardrailsPreparedFlag(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		message  pgproto3.FrontendMessage
		prepared bool
	}{
		"query": {&pgproto3.Query{String: "drop table t"}, false},
		"parse": {&pgproto3.Parse{Name: "s", Query: "drop table t"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			got := make(chan bool, 1)
			fe, client, done := start(t, &records{}, func(pgproto3.FrontendMessage) []pgproto3.BackendMessage { return nil },
				func(c *Config) {
					c.Check = func(_ context.Context, _ []byte, prepared bool) (string, bool) {
						got <- prepared
						return "Do not drop.", true
					}
				})
			fe.Send(tc.message)
			require.NoError(t, fe.Flush())
			_, err := fe.Receive()
			require.NoError(t, err)
			assert.ErrorIs(t, <-done, ErrBlocked)
			_ = client.Close()
			assert.Equal(t, tc.prepared, <-got)
		})
	}
}

// Only what the server discards has to be inspected again.
func TestTracker_Discarded(t *testing.T) {
	t.Parallel()
	all := []string{"a", "b", "Mixed"}
	for statement, want := range map[string][]string{
		"select 1":                   all,
		"prepare c as select 1":      all,
		"call p()":                   all,
		"do $$ begin end $$":         all,
		"discard plans":              all,
		"select 'deallocate'":        all,
		"deallocate a":               {"b", "Mixed"},
		"DEALLOCATE PREPARE A;":      {"b", "Mixed"},
		`deallocate "Mixed"`:         {"a", "b"},
		"deallocate Mixed":           all,
		"deallocate a; deallocate b": {"Mixed"},
		"deallocate all":             nil,
		"discard  all":               nil,
		"deallocate /* x */ a":       nil,
	} {
		tr := &tracker{
			cfg:     Config{Check: func(context.Context, []byte, bool) (string, bool) { return "", false }},
			checked: map[string]bool{"a": true, "b": true, "Mixed": true},
		}
		require.NoError(t, tr.inspect(context.Background(), []byte(statement), false), statement)
		assert.ElementsMatch(t, want, slices.Collect(maps.Keys(tr.checked)), statement)
	}
	// The completion of a statement that keeps others on the server keeps them.
	for _, tag := range []string{"PREPARE", "DO", "CALL", "DEALLOCATE", "DISCARD PLANS"} {
		tr := &tracker{
			statements: map[string]queryaudit.Record{"a": {}},
			portals:    map[string]queryaudit.Record{},
			checked:    map[string]bool{"a": true},
		}
		tr.forget(tag)
		assert.True(t, tr.checked["a"], tag)
	}
	tr := &tracker{statements: map[string]queryaudit.Record{"a": {}}, checked: map[string]bool{"a": true}}
	tr.forget("DISCARD ALL")
	assert.Empty(t, tr.checked)
}
