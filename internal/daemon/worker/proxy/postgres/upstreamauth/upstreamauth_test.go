// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package upstreamauth

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassword = "test-password"

// fakeServer runs script against the server end of a pipe.
func fakeServer(t *testing.T, script func(*pgproto3.Backend)) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		b := pgproto3.NewBackend(server, server)
		if _, err := b.ReceiveStartupMessage(); err != nil {
			return
		}
		script(b)
		// Stay open until the client closes, as a server does.
		_, _ = b.Receive()
	}()
	t.Cleanup(func() {
		_ = client.Close()
		<-done
	})
	return client
}

func reply(b *pgproto3.Backend, msgs ...pgproto3.BackendMessage) {
	for _, m := range msgs {
		b.Send(m)
	}
	_ = b.Flush()
}

func ready(b *pgproto3.Backend) {
	reply(b, &pgproto3.AuthenticationOk{},
		&pgproto3.ParameterStatus{Name: "server_version", Value: "17"},
		&pgproto3.BackendKeyData{ProcessID: 7, SecretKey: []byte{1, 2, 3, 4}},
		&pgproto3.ReadyForQuery{TxStatus: 'I'})
}

type scramOpts struct {
	iterations   int
	badNonce     bool
	badSignature bool
	skipFinal    bool
}

// scramServer is the server side of SCRAM-SHA-256.
func scramServer(o scramOpts) func(*pgproto3.Backend) {
	return func(b *pgproto3.Backend) {
		if o.iterations == 0 {
			o.iterations = 4096
		}
		reply(b, &pgproto3.AuthenticationSASL{AuthMechanisms: []string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"}})
		_ = b.SetAuthType(pgproto3.AuthTypeSASL)
		msg, err := b.Receive()
		if err != nil {
			return
		}
		first := strings.TrimPrefix(string(msg.(*pgproto3.SASLInitialResponse).Data), "n,,")
		_, clientNonce, _ := strings.Cut(first, "r=")
		nonce := clientNonce + "server"
		if o.badNonce {
			nonce = "other"
		}
		salt := []byte("0123456789abcdef")
		serverFirst := "r=" + nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + strconv.Itoa(o.iterations)
		reply(b, &pgproto3.AuthenticationSASLContinue{Data: []byte(serverFirst)})
		_ = b.SetAuthType(pgproto3.AuthTypeSASLContinue)
		msg, err = b.Receive()
		if err != nil {
			return
		}
		final := string(msg.(*pgproto3.SASLResponse).Data)
		withoutProof, proof64, _ := strings.Cut(final, ",p=")
		authMessage := first + "," + serverFirst + "," + withoutProof

		salted, _ := pbkdf2.Key(sha256.New, testPassword, salt, o.iterations, sha256.Size)
		clientKey := hmacSHA256(salted, "Client Key")
		storedKey := sha256.Sum256(clientKey)
		proof, _ := base64.StdEncoding.DecodeString(proof64)
		sig := hmacSHA256(storedKey[:], authMessage)
		if len(proof) != len(sig) {
			return
		}
		for i := range proof {
			proof[i] ^= sig[i]
		}
		if !hmac.Equal(proof, clientKey) {
			reply(b, &pgproto3.ErrorResponse{Code: "28P01", Message: "password authentication failed"})
			return
		}
		serverSig := hmacSHA256(hmacSHA256(salted, "Server Key"), authMessage)
		if o.badSignature {
			serverSig[0] ^= 1
		}
		if !o.skipFinal {
			reply(b, &pgproto3.AuthenticationSASLFinal{Data: []byte("v=" + base64.StdEncoding.EncodeToString(serverSig))})
		}
		ready(b)
	}
}

func login(t *testing.T, conn net.Conn, cfg Config) (*Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return Login(ctx, conn, cfg)
}

func TestLogin_scram(t *testing.T) {
	conn := fakeServer(t, scramServer(scramOpts{}))
	s, err := login(t, conn, Config{User: "app", Password: testPassword, Database: "db"})
	require.NoError(t, err)
	assert.Equal(t, "17", s.Parameters["server_version"])
	assert.Equal(t, uint32(7), s.ProcessID)
	assert.Equal(t, []byte{1, 2, 3, 4}, s.SecretKey)
	assert.Equal(t, byte('I'), s.TxStatus)
	require.NotNil(t, s.Frontend)
}

func TestLogin_md5(t *testing.T) {
	salt := [4]byte{1, 2, 3, 4}
	script := func(b *pgproto3.Backend) {
		reply(b, &pgproto3.AuthenticationMD5Password{Salt: salt})
		_ = b.SetAuthType(pgproto3.AuthTypeMD5Password)
		msg, err := b.Receive()
		if err != nil || msg.(*pgproto3.PasswordMessage).Password != md5Response("app", testPassword, salt) {
			return
		}
		ready(b)
	}
	_, err := login(t, fakeServer(t, script), Config{User: "app", Password: testPassword, AllowMD5: true})
	require.NoError(t, err)

	_, err = login(t, fakeServer(t, script), Config{User: "app", Password: testPassword})
	require.ErrorIs(t, err, ErrRefused)
}

func TestLogin_refused(t *testing.T) {
	send := func(msgs ...pgproto3.BackendMessage) func(*pgproto3.Backend) {
		return func(b *pgproto3.Backend) { reply(b, msgs...) }
	}
	for name, script := range map[string]func(*pgproto3.Backend){
		"cleartext":              send(&pgproto3.AuthenticationCleartextPassword{}),
		"trust":                  send(&pgproto3.AuthenticationOk{}),
		"ready without ok":       send(&pgproto3.ReadyForQuery{TxStatus: 'I'}),
		"parameter before ok":    send(&pgproto3.ParameterStatus{Name: "a", Value: "b"}),
		"only channel binding":   send(&pgproto3.AuthenticationSASL{AuthMechanisms: []string{"SCRAM-SHA-256-PLUS"}}),
		"nonce not extended":     scramServer(scramOpts{badNonce: true}),
		"too few iterations":     scramServer(scramOpts{iterations: 1}),
		"too many iterations":    scramServer(scramOpts{iterations: maxIterations + 1}),
		"wrong server signature": scramServer(scramOpts{badSignature: true}),
		"no server signature":    scramServer(scramOpts{skipFinal: true}),
	} {
		t.Run(name, func(t *testing.T) {
			s, err := login(t, fakeServer(t, script), Config{User: "app", Password: testPassword})
			require.ErrorIs(t, err, ErrRefused)
			assert.Nil(t, s)
			assert.NotContains(t, err.Error(), testPassword)
		})
	}
}

func TestLogin_serverError(t *testing.T) {
	conn := fakeServer(t, scramServer(scramOpts{}))
	_, err := login(t, conn, Config{User: "app", Password: "wrong-password"})
	require.ErrorIs(t, err, ErrServer)
	assert.Contains(t, err.Error(), "28P01")
	assert.NotContains(t, err.Error(), "authentication failed")
	assert.NotContains(t, err.Error(), "wrong-password")
}

func TestLogin_invalidConfig(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	for _, cfg := range []Config{
		{Password: testPassword},
		{User: "app"},
		{User: "app\x00x", Password: testPassword},
		{User: "app", Password: testPassword, Database: "d\x00options"},
	} {
		// Nothing reads the pipe, so writing anything would time out.
		_, err := login(t, client, cfg)
		require.ErrorIs(t, err, ErrRefused)
	}
	_, err := login(t, nil, Config{User: "app", Password: testPassword})
	require.ErrorIs(t, err, ErrRefused)
}

func TestLogin_cancelled(t *testing.T) {
	conn := fakeServer(t, func(b *pgproto3.Backend) {
		// Say nothing until the client gives up.
		_, _ = b.Receive()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := Login(ctx, conn, Config{User: "app", Password: testPassword})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestLogin_RefusedParameters(t *testing.T) {
	t.Parallel()
	for _, params := range []map[string]string{
		{"user": "other"},
		{"Database": "other"},
		{"replication": "true"},
		{"options": "-c role=admin"},
		{"": "x"},
		{"application_name": "a\x00user\x00other"},
	} {
		err := Config{User: "u", Password: "p", Parameters: params}.validate()
		assert.ErrorIs(t, err, ErrRefused, params)
	}
}
