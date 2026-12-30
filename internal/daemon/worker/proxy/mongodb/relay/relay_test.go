// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mongodb/wire"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUser     = "app"
	testPassword = "test-password"
	testName     = "db.test"
)

func testCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{testName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeServer is a MongoDB server that checks the SCRAM-SHA-256 login and
// records the commands it is sent.
type fakeServer struct {
	password string
	// badSignature makes it claim success without knowing the password.
	badSignature bool
	// reply answers a command after the login.
	reply func(name string) wire.Doc

	mu       sync.Mutex
	commands []string
}

func (f *fakeServer) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func mac(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func (f *fakeServer) serve(c net.Conn) {
	defer c.Close()
	salt := []byte("0123456789abcdef")
	var firstBare, serverFirst string
	send := func(to int32, d wire.Doc) bool {
		return wire.Write(c, wire.Message{RequestID: 100, ResponseTo: to, OpCode: wire.OpMsg, Body: wire.DocBody(d.Encode())}) == nil
	}
	for {
		m, err := wire.Read(c, wire.MaxMessage)
		if err != nil {
			return
		}
		msg, err := wire.ParseMsg(m.Body)
		if err != nil {
			return
		}
		els, err := wire.Elements(msg.Body)
		if err != nil || len(els) == 0 {
			return
		}
		payload := func() string {
			e, _ := wire.Lookup(msg.Body, "payload")
			b, _ := e.Bytes()
			return string(b)
		}
		switch name := els[0].Name; name {
		case "hello":
			send(m.RequestID, wire.Doc{
				{Name: "maxBsonObjectSize", Value: int32(16 << 20)}, {Name: "maxMessageSizeBytes", Value: int32(48_000_000)},
				{Name: "maxWriteBatchSize", Value: int32(100_000)}, {Name: "maxWireVersion", Value: int32(21)},
				{Name: "logicalSessionTimeoutMinutes", Value: int32(30)}, {Name: "ok", Value: float64(1)},
			})
		case "saslStart":
			firstBare = strings.TrimPrefix(payload(), "n,,")
			_, nonce, _ := strings.Cut(firstBare, ",r=")
			serverFirst = "r=" + nonce + "server,s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"
			send(m.RequestID, wire.Doc{{Name: "conversationId", Value: int32(1)}, {Name: "done", Value: false}, {Name: "payload", Value: []byte(serverFirst)}, {Name: "ok", Value: float64(1)}})
		case "saslContinue":
			final := payload()
			i := strings.LastIndex(final, ",p=")
			if i < 0 {
				return
			}
			salted, err := pbkdf2.Key(sha256.New, f.password, salt, 4096, sha256.Size)
			if err != nil {
				return
			}
			authMessage := firstBare + "," + serverFirst + "," + final[:i]
			clientKey := mac(salted, "Client Key")
			stored := sha256.Sum256(clientKey)
			proof := mac(stored[:], authMessage)
			for j := range proof {
				proof[j] ^= clientKey[j]
			}
			if final[i+3:] != base64.StdEncoding.EncodeToString(proof) {
				send(m.RequestID, wire.Doc{{Name: "ok", Value: float64(0)}, {Name: "code", Value: int32(18)}, {Name: "errmsg", Value: "Authentication failed for " + testUser}})
				return
			}
			sig := mac(mac(salted, "Server Key"), authMessage)
			if f.badSignature {
				sig[0] ^= 1
			}
			send(m.RequestID, wire.Doc{{Name: "conversationId", Value: int32(1)}, {Name: "done", Value: true}, {Name: "payload", Value: []byte("v=" + base64.StdEncoding.EncodeToString(sig))}, {Name: "ok", Value: float64(1)}})
		default:
			f.mu.Lock()
			f.commands = append(f.commands, name)
			f.mu.Unlock()
			if msg.Flags != 0 {
				return
			}
			d := wire.Doc{{Name: "ok", Value: float64(1)}}
			if f.reply != nil {
				if d = f.reply(name); d == nil {
					return
				}
			}
			send(m.RequestID, d)
		}
	}
}

type harness struct {
	t      *testing.T
	client net.Conn
	done   chan error
	id     int32

	mu       sync.Mutex
	records  []queryaudit.Record
	auditErr error
}

// start runs the relay between an in memory client and the fake server.
func start(t *testing.T, f *fakeServer, change func(*Config)) *harness {
	t.Helper()
	cert, ca := testCert(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	client, workerSide := net.Pipe()
	h := &harness{t: t, client: client, done: make(chan error, 1)}
	t.Cleanup(func() { _ = client.Close() })
	cfg := Config{
		SessionId: "s_1234567890", ConnectionId: "sc_1234567890",
		User: testUser, Password: testPassword, CAPEM: ca, ServerName: testName,
		Dial: func(context.Context) (net.Conn, error) { return net.Dial("tcp", l.Addr().String()) },
		Audit: func(_ context.Context, r queryaudit.Record) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.auditErr != nil {
				return h.auditErr
			}
			h.records = append(h.records, r)
			return nil
		},
	}
	if change != nil {
		change(&cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	go func() { h.done <- Serve(ctx, workerSide, cfg) }()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	return h
}

func (h *harness) send(flags uint32, cmd wire.Doc) error {
	h.id++
	body := wire.MsgBody(flags, append([]byte{0}, cmd.Encode()...))
	if flags&wire.FlagChecksumPresent != 0 {
		body = append(body, 0, 0, 0, 0)
	}
	return wire.Write(h.client, wire.Message{RequestID: h.id, OpCode: wire.OpMsg, Body: body})
}

// run sends a command and returns the reply.
func (h *harness) run(cmd wire.Doc) []byte {
	h.t.Helper()
	require.NoError(h.t, h.send(0, cmd))
	doc, _, err := readReply(h.client, h.id, wire.MaxMessage)
	require.NoError(h.t, err)
	return doc
}

func (h *harness) end() error {
	h.t.Helper()
	select {
	case err := <-h.done:
		return err
	case <-time.After(10 * time.Second):
		h.t.Fatal("the relay did not end")
		return nil
	}
}

func (h *harness) outcomes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, r := range h.records {
		out = append(out, strings.TrimSuffix(r.Verb+" "+r.Outcome+" "+r.ErrorCode, " "))
	}
	return out
}

func cmd(name string, more ...wire.Field) wire.Doc {
	var value any = int32(1)
	switch name {
	case "find", "insert", "count":
		value = "items"
	}
	return append(append(wire.Doc{{Name: name, Value: value}}, more...), wire.Field{Name: "$db", Value: "app"})
}

func TestServe_Commands(t *testing.T) {
	f := &fakeServer{password: testPassword, reply: func(name string) wire.Doc {
		switch name {
		case "find":
			return wire.Doc{{Name: "ok", Value: float64(0)}, {Name: "errmsg", Value: "server text"}, {Name: "code", Value: int32(2)}}
		case "insert":
			return wire.Doc{{Name: "n", Value: int32(0)}, {Name: "writeErrors", Value: wire.Doc{}}, {Name: "writeConcernError", Value: wire.Doc{{Name: "code", Value: int32(64)}}}, {Name: "ok", Value: float64(1)}}
		}
		return wire.Doc{{Name: "ok", Value: float64(1)}}
	}}
	h := start(t, f, nil)

	// The legacy handshake, with credentials of the client, which are ignored.
	query := binary.LittleEndian.AppendUint32(nil, 0)
	query = append(query, "admin.$cmd\x00"...)
	query = append(query, make([]byte, 8)...)
	query = append(query, wire.Doc{{Name: "isMaster", Value: int32(1)}, {Name: "speculativeAuthenticate", Value: wire.Doc{}}}.Encode()...)
	require.NoError(t, wire.Write(h.client, wire.Message{RequestID: 7, OpCode: wire.OpQuery, Body: query}))
	m, err := wire.Read(h.client, wire.MaxMessage)
	require.NoError(t, err)
	assert.Equal(t, wire.OpReply, m.OpCode)
	assert.Equal(t, int32(7), m.ResponseTo)
	hello := m.Body[20:]
	for _, name := range []string{"speculativeAuthenticate", "saslSupportedMechs", "compression", "topologyVersion", "setName"} {
		_, found := wire.Lookup(hello, name)
		assert.False(t, found, name)
	}
	_, found := wire.Lookup(h.run(cmd("hello")), "maxWireVersion")
	assert.True(t, found)

	h.run(cmd("ping"))
	h.run(cmd("find"))
	h.run(cmd("insert"))
	// A checksum and the flag that lets a server stream are not passed on.
	require.NoError(t, h.send(wire.FlagChecksumPresent|1<<16, cmd("count")))
	_, _, err = readReply(h.client, h.id, wire.MaxMessage)
	require.NoError(t, err)

	require.NoError(t, h.client.Close())
	require.NoError(t, h.end())
	assert.Equal(t, []string{"ping", "find", "insert", "count"}, f.seen())
	assert.Equal(t, []string{
		"ping sent", "ping ok", "find sent", "find error 2", "insert sent", "insert error 64", "count sent", "count ok",
	}, h.outcomes())
}

// A command that is not allowed is answered and recorded, and never reaches the
// server. The connection goes on.
func TestServe_Refused(t *testing.T) {
	f := &fakeServer{password: testPassword}
	h := start(t, f, nil)
	commands := []wire.Doc{
		cmd("saslStart"), cmd("saslContinue"), cmd("authenticate"), cmd("logout"), cmd("createUser"),
		cmd("updateUser"), cmd("grantRolesToUser"), cmd("applyOps"), cmd("shutdown"), cmd("someThingNew"),
		cmd("Find"), cmd("$query"),
		cmd("find", wire.Field{Name: "$audit", Value: wire.Doc{}}),
		cmd("find", wire.Field{Name: "$impersonatedUser", Value: "root"}),
		cmd("find", wire.Field{Name: "$tenant", Value: "other"}),
		{{Name: "insert", Value: "system.users"}, {Name: "$db", Value: "admin"}},
	}
	for _, c := range commands {
		reply := h.run(c)
		assert.Equal(t, "13", replyCode(reply), c[0].Name)
	}
	h.run(cmd("ping"))
	require.NoError(t, h.client.Close())
	require.NoError(t, h.end())
	assert.Equal(t, []string{"ping"}, f.seen())
	got := h.outcomes()
	require.Len(t, got, len(commands)+2)
	assert.Equal(t, "createUser refused", got[4])
	assert.Equal(t, "other refused", got[9], "a name the client chose is not recorded")
}

// The names of document sequences are checked as the fields of the body are.
func TestServe_RefusedSequence(t *testing.T) {
	fake := &fakeServer{password: testPassword}
	h := start(t, fake, nil)
	for i, name := range []string{"$audit", "documents"} {
		section := append([]byte{0}, cmd("insert").Encode()...)
		sequence := append([]byte(name+"\x00"), wire.Doc{}.Encode()...)
		section = append(binary.LittleEndian.AppendUint32(append(section, 1), uint32(4+len(sequence))), sequence...)
		id := int32(i + 1)
		require.NoError(t, wire.Write(h.client, wire.Message{RequestID: id, OpCode: wire.OpMsg, Body: wire.MsgBody(0, section)}))
		doc, _, err := readReply(h.client, id, wire.MaxMessage)
		require.NoError(t, err)
		if name == "documents" {
			assert.Empty(t, replyCode(doc))
		} else {
			assert.Equal(t, "13", replyCode(doc))
		}
	}
	require.NoError(t, h.client.Close())
	require.NoError(t, h.end())
	assert.Equal(t, []string{"insert"}, fake.seen())
}

func TestServe_EndsConnection(t *testing.T) {
	for name, send := range map[string]func(h *harness) error{
		"unacknowledged write": func(h *harness) error { return h.send(wire.FlagMoreToCome, cmd("insert")) },
		"unknown flag":         func(h *harness) error { return h.send(1<<3, cmd("ping")) },
		"compressed": func(h *harness) error {
			return wire.Write(h.client, wire.Message{RequestID: 1, OpCode: 2012, Body: make([]byte, 16)})
		},
		"query that is not the handshake": func(h *harness) error {
			b := append(binary.LittleEndian.AppendUint32(nil, 0), "admin.$cmd\x00"...)
			b = append(b, make([]byte, 8)...)
			b = append(b, cmd("ping").Encode()...)
			return wire.Write(h.client, wire.Message{RequestID: 1, OpCode: wire.OpQuery, Body: b})
		},
		"sequence without a name end": func(h *harness) error {
			section := append([]byte{0}, cmd("ping").Encode()...)
			section = append(section, 1, 6, 0, 0, 0, 'a', 'b')
			return wire.Write(h.client, wire.Message{RequestID: 1, OpCode: wire.OpMsg, Body: wire.MsgBody(0, section)})
		},
		"two bodies": func(h *harness) error {
			section := append([]byte{0}, cmd("ping").Encode()...)
			return wire.Write(h.client, wire.Message{RequestID: 1, OpCode: wire.OpMsg, Body: wire.MsgBody(0, append(section, section...))})
		},
		"truncated document": func(h *harness) error {
			return wire.Write(h.client, wire.Message{RequestID: 1, OpCode: wire.OpMsg, Body: wire.DocBody([]byte{9, 0, 0, 0, 0x10, 'a'})})
		},
		"too long": func(h *harness) error {
			b := binary.LittleEndian.AppendUint32(nil, wire.MaxMessage+1)
			_, err := h.client.Write(append(b, make([]byte, 12)...))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeServer{password: testPassword}
			h := start(t, f, nil)
			h.run(cmd("hello"))
			require.NoError(t, send(h))
			assert.Error(t, h.end())
			assert.Empty(t, f.seen())
		})
	}
}

func TestServe_AuditFailure(t *testing.T) {
	f := &fakeServer{password: testPassword}
	h := start(t, f, nil)
	h.run(cmd("ping"))
	h.mu.Lock()
	h.auditErr = errors.New("sink is down")
	h.mu.Unlock()
	require.NoError(t, h.send(0, cmd("insert")))
	assert.ErrorIs(t, h.end(), ErrAudit)
	assert.Equal(t, []string{"ping"}, f.seen(), "nothing is sent without its record")
}

func TestServe_ServerLost(t *testing.T) {
	f := &fakeServer{password: testPassword, reply: func(string) wire.Doc { return nil }}
	h := start(t, f, nil)
	require.NoError(t, h.send(0, cmd("insert")))
	assert.ErrorIs(t, h.end(), ErrRefused)
	assert.Equal(t, []string{"insert sent", "insert error 6"}, h.outcomes())
}

func TestServe_Login(t *testing.T) {
	_, otherCA := testCert(t)
	for name, tc := range map[string]struct {
		server *fakeServer
		change func(*Config)
		want   error
	}{
		"wrong password":        {server: &fakeServer{password: "another"}, want: ErrServer},
		"server proves nothing": {server: &fakeServer{password: testPassword, badSignature: true}, want: ErrRefused},
		"untrusted certificate": {server: &fakeServer{password: testPassword}, change: func(c *Config) { c.CAPEM = otherCA }, want: ErrRefused},
		"wrong server name":     {server: &fakeServer{password: testPassword}, change: func(c *Config) { c.ServerName = "other.test" }, want: ErrRefused},
		"no certificate":        {server: &fakeServer{password: testPassword}, change: func(c *Config) { c.CAPEM = nil }, want: ErrRefused},
		"no password":           {server: &fakeServer{password: testPassword}, change: func(c *Config) { c.Password = "" }, want: ErrRefused},
		"no auditor":            {server: &fakeServer{password: testPassword}, change: func(c *Config) { c.Audit = nil }, want: ErrRefused},
		"invalid connection id": {server: &fakeServer{password: testPassword}, change: func(c *Config) { c.ConnectionId = "" }, want: ErrRefused},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, tc.server, tc.change)
			err := h.end()
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, err.Error(), testPassword)
			assert.NotContains(t, err.Error(), "Authentication failed", "server text is not passed on")
			_, err = h.client.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF)
		})
	}
}
