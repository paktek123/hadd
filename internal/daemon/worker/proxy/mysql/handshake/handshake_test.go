// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handshake

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPassword = "fake-password"

var testSalt = []byte("abcdefghijklmnopqrst")

// verify checks a response as a server does, from the stored double hash.
func verify(t *testing.T, plugin string, resp []byte) {
	t.Helper()
	var got, want []byte
	switch plugin {
	case nativePlugin:
		one := sha1.Sum([]byte(testPassword))
		stored := sha1.Sum(one[:])
		mix := sha1.Sum(append(append([]byte(nil), testSalt...), stored[:]...))
		require.Len(t, resp, len(mix))
		for i := range mix {
			mix[i] ^= resp[i]
		}
		back := sha1.Sum(mix[:])
		got, want = back[:], stored[:]
	default:
		one := sha256.Sum256([]byte(testPassword))
		stored := sha256.Sum256(one[:])
		mix := sha256.Sum256(append(append([]byte(nil), stored[:]...), testSalt...))
		require.Len(t, resp, len(mix))
		for i := range mix {
			mix[i] ^= resp[i]
		}
		back := sha256.Sum256(mix[:])
		got, want = back[:], stored[:]
	}
	assert.Equal(t, want, got)
}

func serverGreeting(caps uint32, plugin string) []byte {
	g := append([]byte{10}, "8.4.0\x00"...)
	g = append(g, 1, 0, 0, 0)
	g = append(append(g, testSalt[:8]...), 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps))
	g = append(g, charsetUTF8, 2, 0)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps>>16))
	g = append(g, 21)
	g = append(g, make([]byte, 10)...)
	g = append(append(g, testSalt[8:]...), 0)
	return append(append(g, plugin...), 0)
}

func testTLS(t *testing.T) (*tls.Config, *tls.Config) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return srv.TLS, &tls.Config{RootCAs: roots, ServerName: "example.com"}
}

// run logs in to a fake server that continues with script after the response.
func run(t *testing.T, plugin string, client *tls.Config, server *tls.Config, script func(c io.ReadWriter, resp []byte)) error {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if writePacket(b, 0, serverGreeting(serverCapabilities|clientSSL, plugin)) != nil {
			return
		}
		if _, err := readPacket(b, 1); err != nil {
			return
		}
		tc := tls.Server(b, server)
		p, err := readPacket(tc, 2)
		if err != nil {
			return
		}
		rest := p[32:]
		i := bytes.IndexByte(rest, 0)
		assert.Equal(t, "app_user", string(rest[:i]))
		rest = rest[i+1:]
		script(tc, rest[1:1+int(rest[0])])
		// Stay open until the client closes, as a pipe refuses deadlines after.
		_, _ = io.Copy(io.Discard, b)
	}()
	_, err := Upstream(context.Background(), a, Config{User: "app_user", Password: testPassword, TLS: client})
	_ = a.Close()
	<-done
	return err
}

func TestUpstream(t *testing.T) {
	t.Parallel()
	server, client := testTLS(t)
	ok := []byte{0, 0, 0, 2, 0, 0, 0}

	require.NoError(t, run(t, nativePlugin, client, server, func(c io.ReadWriter, resp []byte) {
		verify(t, nativePlugin, resp)
		_ = writePacket(c, 3, ok)
	}))
	require.NoError(t, run(t, cachingPlugin, client, server, func(c io.ReadWriter, resp []byte) {
		verify(t, cachingPlugin, resp)
		_ = writePacket(c, 3, []byte{1, 3})
		_ = writePacket(c, 4, ok)
	}))
	require.NoError(t, run(t, cachingPlugin, client, server, func(c io.ReadWriter, _ []byte) {
		_ = writePacket(c, 3, []byte{1, 4})
		p, err := readPacket(c, 4)
		assert.NoError(t, err)
		assert.Equal(t, testPassword+"\x00", string(p))
		_ = writePacket(c, 5, ok)
	}))
	require.NoError(t, run(t, cachingPlugin, client, server, func(c io.ReadWriter, _ []byte) {
		_ = writePacket(c, 3, append(append([]byte{0xfe}, nativePlugin+"\x00"...), append(testSalt, 0)...))
		p, err := readPacket(c, 4)
		assert.NoError(t, err)
		verify(t, nativePlugin, p)
		_ = writePacket(c, 5, ok)
	}))

	err := run(t, nativePlugin, client, server, func(c io.ReadWriter, _ []byte) {
		_ = writePacket(c, 3, append([]byte{0xff, 0x15, 0x04}, "#28000CANARY"...))
	})
	assert.ErrorIs(t, err, ErrServer)
	assert.NotContains(t, err.Error(), "CANARY")

	err = run(t, nativePlugin, client, server, func(c io.ReadWriter, _ []byte) {
		_ = writePacket(c, 3, append(append([]byte{0xfe}, "mysql_clear_password\x00"...), append(testSalt, 0)...))
	})
	assert.ErrorIs(t, err, ErrRefused)

	err = run(t, nativePlugin, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "example.com"}, server,
		func(io.ReadWriter, []byte) { t.Error("logged in to an unverified server") })
	assert.ErrorIs(t, err, ErrRefused)
}

func TestUpstream_Refused(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	good := &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "db"}
	for _, cfg := range []Config{
		{Password: "p", TLS: good},
		{User: "u", TLS: good},
		{User: "u", Password: "p"},
		{User: "u", Password: "p", TLS: &tls.Config{RootCAs: x509.NewCertPool()}},
		{User: "u", Password: "p", TLS: &tls.Config{ServerName: "db"}}, // system roots
		{User: "u", Password: "p", TLS: &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "db", InsecureSkipVerify: true}},
		{User: "u\x00", Password: "p", TLS: good},
	} {
		_, err := Upstream(context.Background(), a, cfg)
		assert.ErrorIs(t, err, ErrRefused)
	}
	// A server without TLS never receives a login.
	go func() { _ = writePacket(b, 0, serverGreeting(serverCapabilities, nativePlugin)) }()
	_, err := Upstream(context.Background(), a, Config{User: "u", Password: "p", TLS: good})
	assert.ErrorIs(t, err, ErrRefused)
}

func login(caps uint32, database string) []byte {
	p := binary.LittleEndian.AppendUint32(nil, caps)
	p = append(p, make([]byte, 28)...)
	p = append(p, "someone\x00"...)
	p = append(p, 3, 'x', 'y', 'z')
	if database != "" {
		p = append(append(p, database...), 0)
	}
	return p
}

func TestReadClient(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	go func() {
		p, err := readPacket(b, 0)
		assert.NoError(t, err)
		g, err := parseGreeting(p)
		assert.NoError(t, err)
		assert.Len(t, g.salt, 20)
		assert.Zero(t, g.capabilities&(clientSSL|clientLocalFiles|clientCompress))
		_ = writePacket(b, 1, login(clientProtocol41|clientSecureConnection|clientConnectWithDB|clientLocalFiles, "app"))
		ok, err := readPacket(b, 2)
		assert.NoError(t, err)
		assert.Equal(t, byte(0), ok[0])
	}()
	cl, err := ReadClient(a, "8.4.0", 7)
	require.NoError(t, err)
	assert.Equal(t, "app", cl.Database)
	assert.Zero(t, cl.Capabilities&clientLocalFiles)
	require.NoError(t, cl.Accept(a))

	_, err = parseLogin(login(clientProtocol41|clientSecureConnection|clientSSL, ""))
	assert.ErrorIs(t, err, ErrRefused)
	_, err = parseLogin(login(0, ""))
	assert.ErrorIs(t, err, ErrRefused)
	_, err = parseLogin(login(clientProtocol41|clientSecureConnection|clientConnectWithDB, ""))
	assert.ErrorIs(t, err, ErrMalformed)
}

func FuzzParse(f *testing.F) {
	f.Add(serverGreeting(serverCapabilities, nativePlugin))
	f.Add(login(clientProtocol41|clientSecureConnection, ""))
	f.Fuzz(func(t *testing.T, p []byte) {
		_, _ = parseGreeting(p)
		_, _ = parseLogin(p)
	})
}
