// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	_ "github.com/paktek123/hadd/internal/daemon/worker/proxy/database"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/selection"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
)

// e2eCertificate returns a self-signed certificate for name and its PEM.
func e2eCertificate(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// e2ePostgres serves one TLS connection that logs in with SCRAM-SHA-256 and
// answers queries. It reports whether the client proved it knows the password.
func e2ePostgres(conn net.Conn, cert tls.Certificate, proven chan<- bool) {
	defer conn.Close()
	// The SSLRequest.
	var request [8]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil || binary.BigEndian.Uint32(request[:4]) != 8 {
		return
	}
	if _, err := conn.Write([]byte{'S'}); err != nil {
		return
	}
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	be := pgproto3.NewBackend(secure, secure)
	if _, err := be.ReceiveStartupMessage(); err != nil {
		return
	}
	be.Send(&pgproto3.AuthenticationSASL{AuthMechanisms: []string{"SCRAM-SHA-256"}})
	if be.Flush() != nil || be.SetAuthType(pgproto3.AuthTypeSASL) != nil {
		return
	}
	msg, err := be.Receive()
	if err != nil {
		return
	}
	initial, ok := msg.(*pgproto3.SASLInitialResponse)
	if !ok {
		return
	}
	first := strings.TrimPrefix(string(initial.Data), "n,,")
	_, nonce, _ := strings.Cut(first, "r=")
	salt := []byte("0123456789abcdef")
	serverFirst := "r=" + nonce + "server,s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"
	be.Send(&pgproto3.AuthenticationSASLContinue{Data: []byte(serverFirst)})
	if be.Flush() != nil || be.SetAuthType(pgproto3.AuthTypeSASLContinue) != nil {
		return
	}
	if msg, err = be.Receive(); err != nil {
		return
	}
	response, ok := msg.(*pgproto3.SASLResponse)
	if !ok {
		return
	}
	withoutProof, proof64, _ := strings.Cut(string(response.Data), ",p=")
	authMessage := first + "," + serverFirst + "," + withoutProof
	mac := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		_, _ = h.Write([]byte(data))
		return h.Sum(nil)
	}
	salted, err := pbkdf2.Key(sha256.New, httpPassword, salt, 4096, sha256.Size)
	if err != nil {
		return
	}
	clientKey := mac(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	signature := mac(storedKey[:], authMessage)
	proof, err := base64.StdEncoding.DecodeString(proof64)
	if err != nil || len(proof) != len(signature) {
		return
	}
	for i := range proof {
		proof[i] ^= signature[i]
	}
	proven <- hmac.Equal(proof, clientKey)
	be.Send(&pgproto3.AuthenticationSASLFinal{Data: []byte("v=" + base64.StdEncoding.EncodeToString(mac(mac(salted, "Server Key"), authMessage)))})
	be.Send(&pgproto3.AuthenticationOk{})
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{1, 2, 3, 4}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		if _, ok := msg.(*pgproto3.Query); !ok {
			return
		}
		be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if be.Flush() != nil {
			return
		}
	}
}

// The input the controller builds is run by the registered handler of the
// worker it was encrypted for, which logs in to the server over TLS.
func TestPostgresSessionEndToEnd(t *testing.T) {
	ctx := httpAuditContext(t)
	storage, creds, keyId := e2eWorker(t, ctx)
	_, otherCreds, _ := e2eWorker(t, ctx)
	decrypt := func(c *types.NodeCredentials) proxy.DecryptFn {
		return func(ctx context.Context, from []byte, to proto.Message) error {
			return nodeenrollment.DecryptMessage(ctx, from, c, to)
		}
	}

	cert, ca := e2eCertificate(t, "db.example.com")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	proven := make(chan bool, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go e2ePostgres(conn, cert, proven)
		}
	}()
	address := listener.Addr().String()

	sess := httpSession("")
	sess.Endpoint = "postgres://" + address
	sess.TargetId = "tpg_1234567890"
	sess.DatabaseUpstream = session.DatabaseUpstream{CaCertificate: ca, TlsServerName: "db.example.com"}
	stored := httpPasswordCredential(t)
	src := databaseContext{
		credentials: func(context.Context, string) ([]session.Credential, error) {
			return []session.Credential{append(session.Credential(nil), stored...)}, nil
		},
		encrypt: func(ctx context.Context, _ string, c *pbs.DatabaseInjectedCredential) ([]byte, error) {
			info, err := types.LoadNodeInformation(ctx, storage, keyId)
			if err != nil {
				return nil, err
			}
			return nodeenrollment.EncryptMessage(ctx, c, info)
		},
	}
	req := &pbs.AuthorizeConnectionRequest{SessionId: sess.PublicId, WorkerId: "w_1"}
	pc, err := newDatabaseProtocolContext(sess, src)(ctx, nil, nil, nil, req, nil, httpConnection, nil)
	require.NoError(t, err)
	assert.NotContains(t, string(pc.GetValue()), httpPassword)

	handler, err := selection.Handler(selection.Input{ProtocolContext: pc, Endpoint: sess.Endpoint})
	require.NoError(t, err)
	dialer, err := proxy.NewProxyDialer(ctx, func(...proxy.Option) (net.Conn, error) {
		return net.Dial("tcp", address)
	})
	require.NoError(t, err)

	// A worker the credential was not encrypted for refuses the session.
	_, refused := net.Pipe()
	_, err = handler(ctx, ctx, decrypt(otherCreds), refused, dialer, httpConnection, pc, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), httpPassword)

	client, server := net.Pipe()
	defer client.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(30*time.Second)))
	run, err := handler(ctx, ctx, decrypt(creds), server, dialer, httpConnection, pc, nil)
	require.NoError(t, err)
	served := make(chan struct{})
	go func() { defer close(served); run() }()

	fe := pgproto3.NewFrontend(client, client)
	until := func() (seen []pgproto3.BackendMessage) {
		for {
			msg, err := fe.Receive()
			require.NoError(t, err)
			if _, ok := msg.(*pgproto3.ReadyForQuery); ok {
				return seen
			}
			if e, failed := msg.(*pgproto3.ErrorResponse); failed {
				t.Fatalf("error response %s: %s", e.Code, e.Message)
			}
			seen = append(seen, msg)
		}
	}
	// The client gives no password and is not asked for one.
	fe.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersion30, Parameters: map[string]string{"user": "me", "database": "orders"}})
	require.NoError(t, fe.Flush())
	until()
	assert.True(t, <-proven, "the server got a proof of the injected password")

	fe.Send(&pgproto3.Query{String: "select 1"})
	require.NoError(t, fe.Flush())
	assert.NotEmpty(t, until())

	fe.Send(&pgproto3.Terminate{})
	require.NoError(t, fe.Flush())
	_ = client.Close()
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection did not end")
	}
}

// A mongodb session's input selects the registered mongodb handler, which only
// the worker it was encrypted for can use. The relay's own tests cover the
// protocol.
func TestMongodbSessionInputReachesHandler(t *testing.T) {
	ctx := httpAuditContext(t)
	storage, creds, keyId := e2eWorker(t, ctx)
	_, otherCreds, _ := e2eWorker(t, ctx)
	decrypt := func(c *types.NodeCredentials) proxy.DecryptFn {
		return func(ctx context.Context, from []byte, to proto.Message) error {
			return nodeenrollment.DecryptMessage(ctx, from, c, to)
		}
	}
	_, ca := e2eCertificate(t, "db.example.com")

	sess := httpSession("")
	sess.Endpoint = "mongodb://127.0.0.1:27017"
	sess.TargetId = "tmg_1234567890"
	sess.DatabaseUpstream = session.DatabaseUpstream{CaCertificate: ca, TlsServerName: "db.example.com"}
	stored := httpPasswordCredential(t)
	src := databaseContext{
		credentials: func(context.Context, string) ([]session.Credential, error) {
			return []session.Credential{append(session.Credential(nil), stored...)}, nil
		},
		encrypt: func(ctx context.Context, _ string, c *pbs.DatabaseInjectedCredential) ([]byte, error) {
			info, err := types.LoadNodeInformation(ctx, storage, keyId)
			if err != nil {
				return nil, err
			}
			return nodeenrollment.EncryptMessage(ctx, c, info)
		},
	}
	req := &pbs.AuthorizeConnectionRequest{SessionId: sess.PublicId, WorkerId: "w_1"}
	pc, err := newDatabaseProtocolContext(sess, src)(ctx, nil, nil, nil, req, nil, httpConnection, nil)
	require.NoError(t, err)
	assert.NotContains(t, string(pc.GetValue()), httpPassword)

	handler, err := selection.Handler(selection.Input{ProtocolContext: pc, Endpoint: sess.Endpoint})
	require.NoError(t, err)
	// The handler reaches the server when it is set up.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	dialer, err := proxy.NewProxyDialer(ctx, func(...proxy.Option) (net.Conn, error) {
		return net.Dial("tcp", listener.Addr().String())
	})
	require.NoError(t, err)

	_, refused := net.Pipe()
	_, err = handler(ctx, ctx, decrypt(otherCreds), refused, dialer, httpConnection, pc, nil)
	require.Error(t, err)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	run, err := handler(ctx, ctx, decrypt(creds), server, dialer, httpConnection, pc, nil)
	require.NoError(t, err)
	assert.NotNil(t, run)
}
