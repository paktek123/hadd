// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package dbinput

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func testCA(t *testing.T) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// plainDecrypt stands in for the worker's decryption: the bytes are the
// marshaled message itself.
func plainDecrypt(_ context.Context, b []byte, m proto.Message) error {
	return proto.Unmarshal(b, m)
}

func TestDecode(t *testing.T) {
	ctx := context.Background()
	cred := func(user, password string) []byte {
		b, err := proto.Marshal(&services.DatabaseInjectedCredential{Username: user, Password: password})
		require.NoError(t, err)
		return b
	}
	valid := &services.DatabaseSessionInput{
		SessionId:          "s_1234567890",
		ConnectionId:       "sc_1234567890",
		TargetId:           "tpg_1234567890",
		Protocol:           "postgres",
		UpstreamAddress:    "db.example.com:5432",
		UpstreamServerName: "db.example.com",
		UpstreamCaPem:      testCA(t),
		Expiration:         timestamppb.New(time.Now().Add(time.Hour)),
		InjectedCredential: cred("app", "secret-value"),
	}
	decode := func(t *testing.T, df proxy.DecryptFn, m proto.Message, protocol string) (*Input, error) {
		t.Helper()
		a, err := anypb.New(m)
		require.NoError(t, err)
		return Decode(ctx, df, a, protocol, "sc_1234567890")
	}

	got, err := decode(t, plainDecrypt, valid, "postgres")
	require.NoError(t, err)
	assert.Equal(t, "app", got.User)
	assert.Equal(t, "secret-value", got.Password)
	assert.Equal(t, "db.example.com:5432", got.Address)

	for name, change := range map[string]func(*services.DatabaseSessionInput){
		"no session id":       func(in *services.DatabaseSessionInput) { in.SessionId = "" },
		"no connection id":    func(in *services.DatabaseSessionInput) { in.ConnectionId = "" },
		"other connection":    func(in *services.DatabaseSessionInput) { in.ConnectionId = "sc_other" },
		"no target id":        func(in *services.DatabaseSessionInput) { in.TargetId = "" },
		"other protocol":      func(in *services.DatabaseSessionInput) { in.Protocol = "mysql" },
		"no port":             func(in *services.DatabaseSessionInput) { in.UpstreamAddress = "db.example.com" },
		"port zero":           func(in *services.DatabaseSessionInput) { in.UpstreamAddress = "db.example.com:0" },
		"port name":           func(in *services.DatabaseSessionInput) { in.UpstreamAddress = "db.example.com:postgres" },
		"no host":             func(in *services.DatabaseSessionInput) { in.UpstreamAddress = ":5432" },
		"no server name":      func(in *services.DatabaseSessionInput) { in.UpstreamServerName = "" },
		"no CA":               func(in *services.DatabaseSessionInput) { in.UpstreamCaPem = "" },
		"not a certificate":   func(in *services.DatabaseSessionInput) { in.UpstreamCaPem = "pem" },
		"no expiration":       func(in *services.DatabaseSessionInput) { in.Expiration = nil },
		"expired":             func(in *services.DatabaseSessionInput) { in.Expiration = timestamppb.New(time.Now().Add(-time.Second)) },
		"no credential":       func(in *services.DatabaseSessionInput) { in.InjectedCredential = nil },
		"no username":         func(in *services.DatabaseSessionInput) { in.InjectedCredential = cred("", "secret-value") },
		"no password":         func(in *services.DatabaseSessionInput) { in.InjectedCredential = cred("app", "") },
		"unreadable password": func(in *services.DatabaseSessionInput) { in.InjectedCredential = []byte{0xff} },
	} {
		t.Run(name, func(t *testing.T) {
			in := proto.Clone(valid).(*services.DatabaseSessionInput)
			change(in)
			got, err := decode(t, plainDecrypt, in, "postgres")
			require.Error(t, err)
			assert.Nil(t, got)
			assert.NotContains(t, err.Error(), "secret-value")
		})
	}

	_, err = decode(t, nil, valid, "postgres")
	assert.Error(t, err)
	_, err = decode(t, plainDecrypt, valid, "redis")
	assert.Error(t, err)
	_, err = decode(t, plainDecrypt, &services.KubernetesSessionInput{}, "postgres")
	assert.Error(t, err)
	_, err = Decode(ctx, plainDecrypt, nil, "postgres", "sc_1234567890")
	assert.Error(t, err)
	_, err = decode(t, func(context.Context, []byte, proto.Message) error { return errors.New("secret-value") }, valid, "postgres")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret-value")
}
