// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package nla

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func av(id uint16, value []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, id)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(value)))
	return append(b, value...)
}

// The sample values of MS-NLMP section 4.2.4.
func TestPublishedVectors(t *testing.T) {
	t.Parallel()
	key := ntowfv2("User", "Domain", "Password")
	assert.Equal(t, unhex(t, "0c868a403bfd7a93a3001ef22ef02e3f"), key)

	info := append(av(2, utf16le("Domain")), av(1, utf16le("Server"))...)
	nt, base := ntResponse(key, unhex(t, "0123456789abcdef"), bytes.Repeat([]byte{0xaa}, 8), make([]byte, 8), info)
	assert.Equal(t, unhex(t, "68cd0ab851e51c96aabc927bebef6a1c"), nt[:16])
	assert.Equal(t, unhex(t, "8de40ccadbc14a82f15cb0ad0de95ca3"), base)

	session := bytes.Repeat([]byte{0x55}, 16)
	enc, err := rc4Once(base, session)
	require.NoError(t, err)
	assert.Equal(t, unhex(t, "c5dad2544fc9799094ce1ce90bc9d03e"), enc)

	s, err := newSealer(session, clientToServer)
	require.NoError(t, err)
	assert.Equal(t, unhex(t, "4788dc861b4782f35d43fd98fe1a2d39"), s.sign)
	assert.Equal(t, unhex(t, "010000007fb38ec5c55d497600000000"+"54e50165bf1936dc996020c1811b0f06fb5f"), s.seal(utf16le("Plaintext")))
}

var testCred = Credential{User: "injected", Domain: "CORP", Password: "fake-password"}

type faults struct {
	version   int
	errorCode int
	wrongKey  bool
	noTime    bool
}

func challengeMessage(f faults) []byte {
	info := av(2, utf16le("CORP"))
	if !f.noTime {
		info = append(info, av(avTimestamp, []byte{1, 2, 3, 4, 5, 6, 7, 8})...)
	}
	info = append(info, av(avEOL, nil)...)
	m := make([]byte, 48)
	copy(m, signature)
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint32(m[20:], clientFlags)
	copy(m[24:], "srvnonce")
	binary.LittleEndian.PutUint16(m[40:], uint16(len(info)))
	binary.LittleEndian.PutUint32(m[44:], 48)
	return append(m, info...)
}

func field(m []byte, at int) []byte {
	n, off := binary.LittleEndian.Uint16(m[at:]), binary.LittleEndian.Uint32(m[at+4:])
	return m[off : off+uint32(n)]
}

// fakeServer checks the client the way a server holding the password does. It
// returns the delegated credential, or nil if the client stopped before that.
func fakeServer(t *testing.T, c net.Conn, publicKey []byte, f faults) *passwordCreds {
	if f.version == 0 {
		f.version = version
	}
	read := func() (tsRequest, bool) {
		r, err := receive(c)
		return r, err == nil
	}
	first, ok := read()
	if !ok {
		return nil
	}
	negotiate := first.NegoTokens[0].Token
	raw := challengeMessage(f)
	if send(c, tsRequest{Version: f.version, ErrorCode: f.errorCode, NegoTokens: []negoToken{{raw}}}) != nil {
		return nil
	}
	second, ok := read()
	if !ok {
		return nil
	}
	msg := second.NegoTokens[0].Token
	nt := field(msg, 20)
	key := ntowfv2("injected", "CORP", "fake-password")
	assert.Equal(t, hmacMD5(key, []byte("srvnonce"), nt[16:]), nt[:16], "password proof")
	assert.Equal(t, utf16le("injected"), field(msg, 36))
	session, err := rc4Once(hmacMD5(key, nt[:16]), field(msg, 52))
	require.NoError(t, err)
	zeroed := append([]byte(nil), msg...)
	copy(zeroed[micOffset:], make([]byte, 16))
	assert.True(t, hmac.Equal(msg[micOffset:micOffset+16], hmacMD5(session, negotiate, raw, zeroed)), "integrity check")

	in, err := newSealer(session, clientToServer)
	require.NoError(t, err)
	out, err := newSealer(session, serverToClient)
	require.NoError(t, err)
	got, err := in.open(second.PubKeyAuth)
	require.NoError(t, err)
	assert.Equal(t, bindingHash(clientHashLabel, second.ClientNonce, publicKey), got)
	if f.wrongKey {
		publicKey = []byte("another key")
	}
	if send(c, tsRequest{Version: f.version, PubKeyAuth: out.seal(bindingHash(serverHashLabel, second.ClientNonce, publicKey))}) != nil {
		return nil
	}
	third, ok := read()
	if !ok {
		return nil
	}
	plain, err := in.open(third.AuthInfo)
	require.NoError(t, err)
	var all tsCredentials
	_, err = asn1.Unmarshal(plain, &all)
	require.NoError(t, err)
	var creds passwordCreds
	_, err = asn1.Unmarshal(all.Credentials, &creds)
	require.NoError(t, err)
	return &creds
}

func run(t *testing.T, f faults, cred Credential, verify bool) (*passwordCreds, error) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	key, err := subjectPublicKey(srv.Certificate())
	require.NoError(t, err)
	a, b := net.Pipe()
	got := make(chan *passwordCreds, 1)
	go func() {
		defer close(got)
		tc := tls.Server(b, srv.TLS)
		if tc.Handshake() == nil {
			got <- fakeServer(t, tc, key, f)
		}
		_ = b.Close()
	}()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	cfg := &tls.Config{RootCAs: roots, ServerName: "example.com", InsecureSkipVerify: !verify}
	conn := tls.Client(a, cfg)
	require.NoError(t, conn.Handshake())
	err = Authenticate(context.Background(), conn, cred)
	_ = a.Close()
	return <-got, err
}

func TestAuthenticate(t *testing.T) {
	t.Parallel()
	got, err := run(t, faults{}, testCred, true)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, utf16le("fake-password"), got.Password)
	assert.Equal(t, utf16le("CORP"), got.Domain)
}

// The password is never delegated unless every check passed.
func TestAuthenticate_Refused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		f      faults
		cred   Credential
		verify bool
		want   error
	}{
		"unverified TLS":   {faults{}, testCred, false, ErrRefused},
		"old version":      {faults{version: 4}, testCred, true, ErrRefused},
		"server error":     {faults{errorCode: -1073741715}, testCred, true, ErrServer},
		"no timestamp":     {faults{noTime: true}, testCred, true, ErrRefused},
		"other public key": {faults{wrongKey: true}, testCred, true, ErrRefused},
		"no password":      {faults{}, Credential{User: "u"}, true, ErrRefused},
	} {
		got, err := run(t, tc.f, tc.cred, tc.verify)
		assert.ErrorIs(t, err, tc.want, name)
		assert.Nil(t, got, name)
		if err != nil {
			assert.NotContains(t, err.Error(), "fake-password", name)
		}
	}
	assert.ErrorIs(t, Authenticate(context.Background(), nil, testCred), ErrRefused)
}

func FuzzParse(f *testing.F) {
	f.Add(challengeMessage(faults{}))
	f.Add([]byte{0x30, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x06})
	f.Fuzz(func(t *testing.T, in []byte) {
		_, _ = parseChallenge(in)
		_, _ = receive(bytes.NewReader(in))
	})
}
