// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassword = "injected-password"

func testCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "redis.test"}, DNSNames: []string{"redis.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type records struct {
	mu   sync.Mutex
	list []queryaudit.Record
	// failAt makes the write of that record fail, counting from one.
	failAt int
}

func (r *records) write(_ context.Context, rec queryaudit.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failAt == len(r.list)+1 {
		return errors.New("sink is down")
	}
	r.list = append(r.list, rec)
	return nil
}

func (r *records) summary() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, rec := range r.list {
		out = append(out, strings.TrimSpace(rec.Verb+" "+rec.Outcome+" "+rec.ErrorCode))
	}
	return out
}

// harness runs a relay against a server that answers each command with answer.
type harness struct {
	client  net.Conn
	replies *bufio.Reader
	audit   *records
	done    chan error

	mu       sync.Mutex
	received []string
}

func (h *harness) got() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.received...)
}

func (h *harness) send(t *testing.T, args ...string) {
	t.Helper()
	var b [][]byte
	for _, a := range args {
		b = append(b, []byte(a))
	}
	_, err := h.client.Write(encode(b...))
	require.NoError(t, err)
}

// reply reads one whole reply, as sent.
func (h *harness) reply(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	_, err := copyReply(&b, h.replies, 0)
	require.NoError(t, err)
	return b.String()
}

func (h *harness) ended(t *testing.T) error {
	t.Helper()
	select {
	case err := <-h.done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the relay did not end")
		return nil
	}
}

func start(t *testing.T, answer func(args []string) string, change ...func(*Config)) *harness {
	t.Helper()
	cert, ca := testCert(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	h := &harness{audit: &records{}, done: make(chan error, 1)}
	go func() {
		raw, err := l.Accept()
		if err != nil {
			return
		}
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		defer conn.Close()
		r := bufio.NewReaderSize(conn, maxLine)
		for {
			args, err := readCommand(r)
			if err != nil {
				return
			}
			var s []string
			for _, a := range args {
				s = append(s, string(a))
			}
			h.mu.Lock()
			h.received = append(h.received, strings.Join(s, " "))
			h.mu.Unlock()
			out := "+OK\r\n"
			switch {
			case s[0] == "AUTH":
				if len(s) != 3 || s[1] != "app" || s[2] != testPassword {
					out = "-WRONGPASS secret-server-text\r\n"
				}
			case answer != nil:
				out = answer(s)
			}
			if _, err := io.WriteString(conn, out); err != nil {
				return
			}
		}
	}()

	client, relaySide := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(30*time.Second)))
	h.client, h.replies = client, bufio.NewReaderSize(client, maxLine)
	cfg := Config{
		SessionId: "s_1", ConnectionId: "sc_1", User: "app", Password: testPassword, CAPEM: ca, ServerName: "redis.test",
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
		},
		Audit: h.audit.write,
	}
	for _, f := range change {
		f(&cfg)
	}
	go func() { h.done <- Serve(context.Background(), relaySide, cfg) }()
	return h
}

func TestServe(t *testing.T) {
	h := start(t, func(args []string) string {
		switch args[0] {
		case "GET":
			return "$13\r\nsecret-result\r\n"
		case "INCR":
			return "-WRONGTYPE secret-server-text\r\n"
		case "HELLO":
			return "%2\r\n+server\r\n+redis\r\n+modules\r\n*0\r\n"
		case "HGETALL":
			return "|1\r\n+ttl\r\n:3\r\n%1\r\n$1\r\nf\r\n$-1\r\n"
		}
		return "+OK\r\n"
	})
	h.send(t, "HELLO", "3", "SETNAME", "app")
	assert.Equal(t, "%2\r\n+server\r\n+redis\r\n+modules\r\n*0\r\n", h.reply(t))
	h.send(t, "GET", "secret-key")
	assert.Equal(t, "$13\r\nsecret-result\r\n", h.reply(t))
	h.send(t, "INCR", "secret-key")
	assert.Equal(t, "-WRONGTYPE secret-server-text\r\n", h.reply(t))
	h.send(t, "HGETALL", "k")
	assert.Equal(t, "|1\r\n+ttl\r\n:3\r\n%1\r\n$1\r\nf\r\n$-1\r\n", h.reply(t))
	h.send(t, "CONFIG", "GET", "requirepass")
	assert.Equal(t, refusedReply, h.reply(t))
	h.send(t, "QUIT")
	assert.Equal(t, "+OK\r\n", h.reply(t))
	require.NoError(t, h.ended(t))

	assert.Equal(t, []string{"AUTH app " + testPassword, "HELLO 3 SETNAME app", "GET secret-key", "INCR secret-key", "HGETALL k", "QUIT"}, h.got())
	assert.Equal(t, []string{
		"hello sent", "hello ok", "get sent", "get ok", "incr sent", "incr error WRONGTYPE",
		"hgetall sent", "hgetall ok", "other refused", "quit sent", "quit ok",
	}, h.audit.summary())
	for _, r := range h.audit.list {
		assert.Equal(t, queryaudit.Redis, r.Protocol)
		assert.NotContains(t, r.Verb+r.ErrorCode, "secret")
	}
}

func TestServe_refused(t *testing.T) {
	h := start(t, nil)
	refused := [][]string{
		{"AUTH", "default", "x"},
		{"hello", "3", "AUTH", "default", "x"},
		{"HELLO", "3", "SETNAME", "a", "AUTH", "default", "x"},
		{"RESET"},
		{"FLUSHALL"},
		{"FLUSHDB"},
		{"ACL", "SETUSER", "app", "nopass"},
		{"ACL", "GETUSER", "app"},
		{"CONFIG", "SET", "requirepass", "x"},
		{"EVAL", "return 1", "0"},
		{"MONITOR"},
		{"MIGRATE", "h", "1", "k", "0", "1"},
		{"SUBSCRIBE", "c"},
		{"CLIENT", "REPLY", "OFF"},
		{"CLIENT", "TRACKING", "ON"},
		{"CLIENT"},
		{"REPLICAOF", "h", "1"},
		{"SHUTDOWN"},
		{"MODULE.COMMAND"},
		{""},
	}
	for _, args := range refused {
		h.send(t, args...)
		assert.Equal(t, refusedReply, h.reply(t), args)
	}
	require.NoError(t, h.client.Close())
	require.NoError(t, h.ended(t))
	assert.Equal(t, []string{"AUTH app " + testPassword}, h.got(), "nothing refused may reach the server")
	assert.Len(t, h.audit.summary(), len(refused))
}

func TestServe_refusedInTransaction(t *testing.T) {
	h := start(t, nil)
	h.send(t, "MULTI")
	h.reply(t)
	h.send(t, "CONFIG", "GET", "x")
	assert.Equal(t, refusedReply, h.reply(t))
	assert.ErrorIs(t, h.ended(t), ErrRefused)
}

func TestServe_malformed(t *testing.T) {
	for name, data := range map[string]string{
		"inline":            "GET k\r\n",
		"empty array":       "*0\r\n",
		"negative count":    "*-1\r\n",
		"signed length":     "*1\r\n$+4\r\nPING\r\n",
		"wrong length":      "*1\r\n$3\r\nPING\r\n",
		"huge length":       "*1\r\n$999999999\r\n",
		"too many args":     "*65537\r\n",
		"not a bulk string": "*1\r\n+PING\r\n",
		"bare newline":      "*1\n$4\nPING\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, nil)
			go func() { _, _ = io.WriteString(h.client, data) }()
			assert.ErrorIs(t, h.ended(t), ErrRefused)
			assert.Equal(t, []string{"AUTH app " + testPassword}, h.got())
		})
	}
}

func TestServe_badReply(t *testing.T) {
	for name, out := range map[string]string{
		"push":      ">1\r\n+message\r\n",
		"streamed":  "$?\r\n",
		"unknown":   "@1\r\n",
		"too deep":  strings.Repeat("*1\r\n", maxDepth+2) + ":1\r\n",
		"long line": "+" + strings.Repeat("a", maxLine+1) + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, func([]string) string { return out })
			go func() { _, _ = io.Copy(io.Discard, h.replies) }()
			h.send(t, "PING")
			assert.ErrorIs(t, h.ended(t), ErrRefused)
			assert.Equal(t, []string{"ping sent", "ping error other"}, h.audit.summary())
		})
	}
}

func TestServe_auditFailure(t *testing.T) {
	for failAt, wantReached := range map[int]int{1: 1, 2: 2} {
		h := start(t, nil)
		h.audit.failAt = failAt
		go func() { _, _ = io.Copy(io.Discard, h.replies) }()
		h.send(t, "SET", "k", "v")
		assert.ErrorIs(t, h.ended(t), ErrAudit)
		assert.Len(t, h.got(), wantReached, "a command is not sent before its record is written")
	}
}

func TestServe_clientLeavesWhileWaiting(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	h := start(t, func([]string) string { <-release; return "+OK\r\n" })
	h.send(t, "BLPOP", "k", "0")
	require.Eventually(t, func() bool { return len(h.got()) == 2 }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, h.client.Close())
	assert.Error(t, h.ended(t))
}

func TestServe_login(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"wrong password":    func(c *Config) { c.Password = "wrong" },
		"wrong server name": func(c *Config) { c.ServerName = "other.test" },
		"wrong CA":          func(c *Config) { _, c.CAPEM = testCert(t) },
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, nil, change)
			assert.Equal(t, loginReply, h.reply(t))
			err := h.ended(t)
			assert.ErrorIs(t, err, ErrRefused)
			assert.NotContains(t, err.Error(), "secret")
			assert.Empty(t, h.audit.summary())
		})
	}
	for name, change := range map[string]func(*Config){
		"no password": func(c *Config) { c.Password = "" },
		"no user":     func(c *Config) { c.User = "" },
		"no CA":       func(c *Config) { c.CAPEM = nil },
		"no name":     func(c *Config) { c.ServerName = "" },
		"no auditor":  func(c *Config) { c.Audit = nil },
		"bad id":      func(c *Config) { c.SessionId = "a b" },
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, nil, change)
			assert.ErrorIs(t, h.ended(t), ErrRefused)
			assert.Empty(t, h.got())
		})
	}
}

// TestRealServer runs the relay against a real Redis server over TLS.
// internal/tests/database/redis_e2e.sh starts one and sets these.
func TestRealServer(t *testing.T) {
	addr := os.Getenv("HADD_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("HADD_TEST_REDIS_ADDR is not set")
	}
	ca, err := os.ReadFile(os.Getenv("HADD_TEST_REDIS_CA"))
	require.NoError(t, err)
	client, relaySide := net.Pipe()
	defer client.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(time.Minute)))
	audit := &records{}
	done := make(chan error, 1)
	cfg := Config{
		SessionId: "s_1", ConnectionId: "sc_1", User: os.Getenv("HADD_TEST_REDIS_USER"),
		Password: os.Getenv("HADD_TEST_REDIS_PASSWORD"), CAPEM: ca, ServerName: "db.test",
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		Audit: audit.write,
	}
	go func() { done <- Serve(context.Background(), relaySide, cfg) }()
	h := &harness{client: client, replies: bufio.NewReaderSize(client, maxLine), done: done}
	ask := func(want string, args ...string) {
		t.Helper()
		h.send(t, args...)
		assert.Equal(t, want, h.reply(t), args)
	}
	ask("$3\r\napp\r\n", "ACL", "WHOAMI")
	ask("+OK\r\n", "SET", "relay:k", "value")
	ask("$5\r\nvalue\r\n", "GET", "relay:k")
	ask(refusedReply, "AUTH", "default", "x")
	ask("+OK\r\n", "MULTI")
	ask("+QUEUED\r\n", "DEL", "relay:k")
	ask("*1\r\n:1\r\n", "EXEC")
	h.send(t, "HELLO", "3")
	assert.True(t, strings.HasPrefix(h.reply(t), "%"), "RESP3 map")
	ask("_\r\n", "GET", "relay:k")
	ask("+OK\r\n", "QUIT")
	require.NoError(t, h.ended(t))
	assert.Contains(t, audit.summary(), "get ok")
}

func TestServe_guardrails(t *testing.T) {
	var checked []string
	var uninspected int
	rules := func(c *Config) {
		c.Check = func(_ context.Context, statement []byte) (string, bool) {
			checked = append(checked, string(statement))
			if strings.HasPrefix(string(statement), "del ") {
				return "no\r\ndeleting", true
			}
			return "", false
		}
		c.Uninspected = func(context.Context) { uninspected++ }
	}

	// A blocked command is not sent and not on record as sent, and the
	// connection ends. Nothing of a transaction it was in runs.
	h := start(t, nil, rules)
	h.send(t, "MULTI")
	h.reply(t)
	h.send(t, "DEL", "secret-key")
	assert.Equal(t, "-ERR no  deleting\r\n", h.reply(t))
	err := h.ended(t)
	assert.ErrorIs(t, err, ErrBlocked)
	assert.NotContains(t, err.Error(), "secret")
	assert.Equal(t, []string{"AUTH app " + testPassword, "MULTI"}, h.got())
	assert.Equal(t, []string{"multi sent", "multi ok"}, h.audit.summary())
	assert.Equal(t, []string{"multi", `del "secret-key"`}, checked)
	assert.Zero(t, uninspected)

	// Data that is not understood is on record as not inspected.
	h = start(t, nil, rules)
	_, err = io.WriteString(h.client, "del k\r\n")
	require.NoError(t, err)
	assert.ErrorIs(t, h.ended(t), ErrRefused)
	assert.Equal(t, 1, uninspected)
}

func TestCommandLine(t *testing.T) {
	line := func(args ...string) string {
		var b [][]byte
		for _, a := range args {
			b = append(b, []byte(a))
		}
		return string(commandLine(b))
	}
	assert.Equal(t, "ping", line("PING"))
	assert.Equal(t, `set "k" "a b" "\"q\""`, line("SeT", "k", "a b", `"q"`))
	assert.Equal(t, `set "k\r\n" "\x00\xff\u200b"`, line("set", "k\r\n", "\x00\xff\u200b"))
	// A command too long to inspect gives a line that is still too long.
	long := strings.Repeat("a", guardrails.MaxStatementLen*2)
	got := line("mset", long, long)
	assert.Greater(t, len(got), guardrails.MaxStatementLen)
	assert.Less(t, len(got), guardrails.MaxStatementLen+64)
}
