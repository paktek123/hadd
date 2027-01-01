// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/tds"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	injectedUser     = "injected"
	injectedPassword = "injected-secret"
)

func testCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "db.test"}, DNSNames: []string{"db.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// serverHandshake is the server side of the TLS handshake inside PRELOGIN.
type serverHandshake struct {
	net.Conn
	done    bool
	in, out bytes.Buffer
}

func (c *serverHandshake) flush() error {
	if c.out.Len() == 0 {
		return nil
	}
	defer c.out.Reset()
	return tds.WriteMessage(c.Conn, tds.TypePreLogin, 0, c.out.Bytes(), tds.DefaultPacketSize)
}

func (c *serverHandshake) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	return c.out.Write(p)
}

func (c *serverHandshake) Read(p []byte) (int, error) {
	if c.done {
		return c.Conn.Read(p)
	}
	if err := c.flush(); err != nil {
		return 0, err
	}
	if c.in.Len() == 0 {
		packet, err := tds.ReadPacket(c.Conn)
		if err != nil {
			return 0, err
		}
		c.in.Write(packet.Payload())
	}
	return c.in.Read(p)
}

func token(t byte, body []byte) []byte {
	return append(binary.LittleEndian.AppendUint16([]byte{t}, uint16(len(body))), body...)
}

func done(status uint16) []byte {
	b := make([]byte, tds.DoneLen)
	b[0] = 0xfd
	binary.LittleEndian.PutUint16(b[1:], status)
	return b
}

type fakeServer struct {
	encryption    byte
	loginResponse []byte

	mu       sync.Mutex
	login    []byte
	messages []*tds.Message
	// largest is the largest packet of a command.
	largest int
}

func (f *fakeServer) got() []*tds.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.messages
}

func (f *fakeServer) serve(conn net.Conn, cert tls.Certificate) {
	defer conn.Close()
	if _, err := tds.ReadMessage(conn, 1<<16); err != nil {
		return
	}
	_ = tds.WriteMessage(conn, tds.TypeResponse, 0, tds.PreLogin(tds.PreLoginOption{Token: tds.PreLoginEncryption, Data: []byte{f.encryption}}), 4096)
	h := &serverHandshake{Conn: conn}
	tc := tls.Server(h, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		return
	}
	if err := h.flush(); err != nil {
		return
	}
	h.done = true
	m, err := tds.ReadMessage(tc, 1<<16)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.login = m.Payload
	f.mu.Unlock()
	_ = tds.WriteMessage(tc, tds.TypeResponse, 0, f.loginResponse, 4096)
	for {
		m, err := tds.ReadMessage(&sizes{Reader: tc, f: f}, 1<<20)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.messages = append(f.messages, m)
		f.mu.Unlock()
		status := uint16(0)
		switch {
		case m.Type == tds.TypeAttention:
			status = tds.DoneAttention
		case bytes.Contains(m.Payload, tds.UCS2("fail")):
			status = tds.DoneError
		case bytes.Contains(m.Payload, tds.UCS2("wait")):
			continue
		}
		// Small packets, so that the DONE token is split between two.
		response := append(bytes.Repeat([]byte{0xd1}, 600-20), done(status)...)
		_ = tds.WriteMessage(tc, tds.TypeResponse, 0, response, 512+80)
		_ = tds.WriteMessage(tc, tds.TypeResponse, 0, nil, 512)
		return
	}
}

// sizes notes the length of each packet read from its header.
type sizes struct {
	io.Reader
	f *fakeServer
}

func (s *sizes) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if len(p) == tds.HeaderLen && n == tds.HeaderLen {
		s.f.mu.Lock()
		s.f.largest = max(s.f.largest, int(binary.BigEndian.Uint16(p[2:4])))
		s.f.mu.Unlock()
	}
	return n, err
}

type harness struct {
	client  net.Conn
	server  *fakeServer
	err     chan error
	mu      sync.Mutex
	records []queryaudit.Record
	// fail makes the sink refuse the records with this outcome.
	fail string
}

func (h *harness) got() []queryaudit.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.records
}

func start(t *testing.T, server *fakeServer, caPEM []byte, fail string, opts ...func(*Config)) *harness {
	t.Helper()
	cert, ca := testCert(t)
	if caPEM == nil {
		caPEM = ca
	}
	if server.loginResponse == nil {
		server.loginResponse = append(token(0xad, []byte{1}), done(0)...)
	}
	client, proxied := net.Pipe()
	upstream, served := net.Pipe()
	h := &harness{client: client, server: server, err: make(chan error, 1), fail: fail}
	go server.serve(served, cert)
	go func() {
		cfg := Config{
			SessionId: "s_1", ConnectionId: "sc_1", User: injectedUser, Password: injectedPassword,
			CAPEM: caPEM, ServerName: "db.test",
			Dial: func(context.Context) (net.Conn, error) { return upstream, nil },
			Audit: func(_ context.Context, r queryaudit.Record) error {
				if r.Outcome == h.fail {
					return errors.New("sink down")
				}
				h.mu.Lock()
				defer h.mu.Unlock()
				h.records = append(h.records, r)
				return nil
			},
		}
		for _, o := range opts {
			o(&cfg)
		}
		h.err <- Serve(context.Background(), proxied, cfg)
	}()
	require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
	t.Cleanup(func() { _ = client.Close() })
	return h
}

func (h *harness) send(t *testing.T, typ byte, payload []byte) {
	t.Helper()
	require.NoError(t, tds.WriteMessage(h.client, typ, 0, payload, 4096))
}

func (h *harness) read(t *testing.T) []byte {
	t.Helper()
	m, err := tds.ReadMessage(h.client, 1<<20)
	require.NoError(t, err)
	return m.Payload
}

// clientLogin signs in as a client that must not be obeyed about who it is.
func (h *harness) clientLogin(t *testing.T) []byte {
	t.Helper()
	h.send(t, tds.TypePreLogin, tds.PreLogin(tds.PreLoginOption{Token: tds.PreLoginEncryption, Data: []byte{tds.EncryptOff}}))
	options, err := tds.ParsePreLogin(h.read(t))
	require.NoError(t, err)
	assert.Equal(t, []byte{tds.EncryptNotSup}, options[tds.PreLoginEncryption])
	login := &tds.Login{TDSVersion: 0x74000004, PacketSize: 4096, Database: "app", AppName: "test"}
	b, err := login.Encode("sa", "guessed")
	require.NoError(t, err)
	h.send(t, tds.TypeLogin7, b)
	return h.read(t)
}

func headers() []byte { return []byte{4, 0, 0, 0} }

func batch(sql string) []byte { return append(headers(), tds.UCS2(sql)...) }

func TestServe(t *testing.T) {
	server := &fakeServer{encryption: tds.EncryptOn}
	h := start(t, server, nil, "none")
	h.clientLogin(t)

	sent, err := tds.ParseLogin(server.login)
	require.NoError(t, err)
	assert.Equal(t, "app", sent.Database)
	want, err := sent.Encode(injectedUser, injectedPassword)
	require.NoError(t, err)
	assert.Equal(t, want, server.login, "the login holds the injected credential only")

	h.send(t, tds.TypeSQLBatch, batch("select 'CANARY'"))
	response := h.read(t)
	assert.Len(t, response, 580+tds.DoneLen)
	require.Len(t, h.got(), 2)
	assert.Equal(t, queryaudit.Record{
		SessionId: "s_1", ConnectionId: "sc_1", Protocol: queryaudit.MSSQL, Command: queryaudit.CommandQuery,
		Verb: "select", Bytes: len("select 'CANARY'"), Outcome: queryaudit.OutcomeSent,
	}, h.got()[0])
	assert.Equal(t, queryaudit.OutcomeOK, h.got()[1].Outcome)
	require.Len(t, server.got(), 1)
	assert.Equal(t, batch("select 'CANARY'"), server.got()[0].Payload)
}

func TestServe_ErrorAndCancel(t *testing.T) {
	h := start(t, &fakeServer{encryption: tds.EncryptReq}, nil, "none")
	h.clientLogin(t)
	h.send(t, tds.TypeSQLBatch, batch("delete fail"))
	h.read(t)
	require.Len(t, h.got(), 2)
	assert.Equal(t, queryaudit.OutcomeError, h.got()[1].Outcome)

	h = start(t, &fakeServer{encryption: tds.EncryptOn}, nil, "none")
	h.clientLogin(t)
	h.send(t, tds.TypeSQLBatch, batch("select wait"))
	h.send(t, tds.TypeAttention, nil)
	h.read(t)
	require.Len(t, h.got(), 2)
	assert.Equal(t, queryaudit.OutcomeError, h.got()[1].Outcome)
}

// Nothing reaches the server without its record, and a sink that fails ends
// the connection.
func TestServe_AuditFailure(t *testing.T) {
	server := &fakeServer{encryption: tds.EncryptOn}
	h := start(t, server, nil, queryaudit.OutcomeSent)
	h.clientLogin(t)
	h.send(t, tds.TypeSQLBatch, batch("select 1"))
	require.ErrorIs(t, <-h.err, ErrAudit)
	assert.Empty(t, server.got())

	h = start(t, &fakeServer{encryption: tds.EncryptOn}, nil, queryaudit.OutcomeOK)
	h.clientLogin(t)
	h.send(t, tds.TypeSQLBatch, batch("select 1"))
	go func() { _, _ = io.Copy(io.Discard, h.client) }()
	require.ErrorIs(t, <-h.err, ErrAudit)
}

func TestServe_RefusedCommands(t *testing.T) {
	for name, message := range map[string]struct {
		typ     byte
		payload []byte
	}{
		"second login":            {tds.TypeLogin7, make([]byte, 100)},
		"bulk load":               {tds.TypeBulkLoad, batch("x")},
		"sspi":                    {0x11, batch("x")},
		"federated token":         {0x08, batch("x")},
		"unknown":                 {0x53, batch("x")},
		"distributed transaction": {tds.TypeTransManager, append(headers(), 1, 0)},
		"short batch":             {tds.TypeSQLBatch, []byte{4, 0}},
		"bad header length":       {tds.TypeSQLBatch, []byte{99, 0, 0, 0}},
		"odd text":                {tds.TypeSQLBatch, append(headers(), 'a')},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{encryption: tds.EncryptOn}
			h := start(t, server, nil, "none")
			h.clientLogin(t)
			h.send(t, message.typ, message.payload)
			require.ErrorIs(t, <-h.err, ErrRefused)
			assert.Empty(t, server.got())
			assert.Empty(t, h.got())
		})
	}
}

// The client is told nothing of why the server could not be signed in to.
func TestServe_LoginRefused(t *testing.T) {
	_, otherCA := testCert(t)
	routing := append(token(0xad, []byte{1}), token(0xe3, []byte{20, 0, 0})...)
	for name, tc := range map[string]struct {
		server *fakeServer
		ca     []byte
	}{
		"no encryption":     {server: &fakeServer{encryption: tds.EncryptNotSup}},
		"login encryption":  {server: &fakeServer{encryption: tds.EncryptOff}},
		"untrusted":         {server: &fakeServer{encryption: tds.EncryptOn}, ca: otherCA},
		"server error":      {server: &fakeServer{encryption: tds.EncryptOn, loginResponse: append(token(0xaa, []byte("CANARY")), done(2)...)}},
		"routing":           {server: &fakeServer{encryption: tds.EncryptOn, loginResponse: append(routing, done(0)...)}},
		"not acknowledged":  {server: &fakeServer{encryption: tds.EncryptOn, loginResponse: done(0)}},
		"unexpected tokens": {server: &fakeServer{encryption: tds.EncryptOn, loginResponse: append(token(0xed, []byte{1}), done(0)...)}},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, tc.server, tc.ca, "none")
			assert.Equal(t, tds.LoginFailed(), h.clientLogin(t))
			err := <-h.err
			require.ErrorIs(t, err, ErrRefused)
			assert.NotContains(t, err.Error(), "CANARY")
			assert.NotContains(t, err.Error(), injectedPassword)
		})
	}
}

// Commands go to the server in packets of the size it chose.
func TestServe_PacketSize(t *testing.T) {
	size := tds.UCS2("512")
	change := append(append([]byte{4, 3}, size...), 0)
	response := append(token(0xad, []byte{1}), token(0xe3, change)...)
	server := &fakeServer{encryption: tds.EncryptOn, loginResponse: append(response, done(0)...)}
	h := start(t, server, nil, "none")
	h.clientLogin(t)
	sql := "select '" + strings.Repeat("a", 2000) + "'"
	h.send(t, tds.TypeSQLBatch, batch(sql))
	h.read(t)
	server.mu.Lock()
	defer server.mu.Unlock()
	require.Len(t, server.messages, 1)
	assert.Equal(t, batch(sql), server.messages[0].Payload)
	assert.Equal(t, 512, server.largest)
}

// A client that does not log in, or a server that does not answer, is not
// waited for.
func TestServe_LoginTimeout(t *testing.T) {
	_, ca := testCert(t)
	for name, login := range map[string]bool{"silent client": false, "silent server": true} {
		t.Run(name, func(t *testing.T) {
			client, proxied := net.Pipe()
			upstream, silent := net.Pipe()
			defer silent.Close()
			defer client.Close()
			go func() { _, _ = io.Copy(io.Discard, silent) }()
			result := make(chan error, 1)
			go func() {
				result <- Serve(context.Background(), proxied, Config{
					SessionId: "s_1", ConnectionId: "sc_1", User: injectedUser, Password: injectedPassword,
					CAPEM: ca, ServerName: "db.test", loginTimeout: 200 * time.Millisecond,
					Dial:  func(context.Context) (net.Conn, error) { return upstream, nil },
					Audit: func(context.Context, queryaudit.Record) error { return nil },
				})
			}()
			if login {
				require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
				h := &harness{client: client}
				assert.Equal(t, tds.LoginFailed(), h.clientLogin(t))
			}
			select {
			case err := <-result:
				assert.ErrorIs(t, err, ErrRefused)
			case <-time.After(5 * time.Second):
				t.Fatal("the login was waited for")
			}
		})
	}
}

// A statement a rule blocks never reaches the server and is not recorded as
// sent; other statements are relayed as usual.
func TestServe_Guardrails(t *testing.T) {
	guarded := func(c *Config) {
		c.Check = func(_ context.Context, statement []byte) (string, bool) {
			return "blocked by a rule", strings.Contains(string(statement), "drop")
		}
		c.Uninspected = func(context.Context) {}
	}
	allowed := &fakeServer{encryption: tds.EncryptOn}
	h := start(t, allowed, nil, "none", guarded)
	h.clientLogin(t)
	h.send(t, tds.TypeSQLBatch, batch("select 1"))
	h.read(t)
	require.Len(t, h.got(), 2)
	assert.Equal(t, queryaudit.OutcomeSent, h.got()[0].Outcome)
	require.Len(t, allowed.got(), 1)

	server := &fakeServer{encryption: tds.EncryptOn}
	h = start(t, server, nil, "none", guarded)
	h.clientLogin(t)
	h.send(t, tds.TypeSQLBatch, batch("drop table t"))
	assert.Equal(t, tds.Refused("blocked by a rule"), h.read(t))
	require.ErrorIs(t, <-h.err, ErrBlocked)
	assert.Empty(t, server.got(), "the blocked statement is not forwarded")
	assert.Empty(t, h.got(), "the blocked statement has no sent record")
}
func TestServe_CheckNeedsUninspected(t *testing.T) {
	h := start(t, &fakeServer{encryption: tds.EncryptOn}, nil, "none", func(c *Config) {
		c.Check = func(context.Context, []byte) (string, bool) { return "", false }
	})
	require.ErrorIs(t, <-h.err, ErrRefused)
}
