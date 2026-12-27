// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handshake

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Config is the login to perform on the server.
type Config struct {
	User     string
	Password string
	// Database is selected at login when set.
	Database string
	// TLS verifies the server. It must hold the CA certificates to trust, as
	// system roots are never used, name the server and not skip verification.
	TLS *tls.Config
}

// Server is a logged in connection, ready for commands.
type Server struct {
	// Conn is the TLS connection to use from now on.
	Conn net.Conn
	// Version is the version string the server sent.
	Version string
}

func (c Config) validate() error {
	switch {
	case c.User == "" || c.Password == "":
		return fmt.Errorf("%w: no user name or password", ErrRefused)
	case strings.ContainsRune(c.User, 0), strings.ContainsRune(c.Database, 0), strings.ContainsRune(c.Password, 0):
		return fmt.Errorf("%w: a login value contains NUL", ErrRefused)
	case c.TLS == nil || c.TLS.RootCAs == nil || c.TLS.ServerName == "" || c.TLS.InsecureSkipVerify:
		return fmt.Errorf("%w: server verification is required", ErrRefused)
	}
	return nil
}

type greeting struct {
	version      string
	capabilities uint32
	salt         []byte
	plugin       string
}

func parseGreeting(p []byte) (greeting, error) {
	var g greeting
	b := &buffer{b: p}
	if b.uint8() != 10 {
		return g, ErrMalformed
	}
	g.version = b.cstring()
	b.next(4) // connection id
	g.salt = append([]byte(nil), b.next(8)...)
	b.next(1)
	low := b.uint16()
	b.next(3) // character set, status
	g.capabilities = uint32(low) | uint32(b.uint16())<<16
	authLen := int(b.uint8())
	b.next(10)
	rest := b.next(max(13, authLen-8))
	g.plugin = b.cstring()
	if b.bad || len(rest) == 0 || rest[len(rest)-1] != 0 {
		return g, ErrMalformed
	}
	g.salt = append(g.salt, rest[:len(rest)-1]...)
	return g, nil
}

// scramble answers the challenge salt for the plugin.
func scramble(plugin, password string, salt []byte) ([]byte, error) {
	if len(salt) != 20 {
		return nil, ErrMalformed
	}
	switch plugin {
	case nativePlugin:
		one := sha1.Sum([]byte(password))
		two := sha1.Sum(one[:])
		mix := sha1.Sum(append(append([]byte(nil), salt...), two[:]...))
		for i := range mix {
			mix[i] ^= one[i]
		}
		return mix[:], nil
	case cachingPlugin:
		one := sha256.Sum256([]byte(password))
		two := sha256.Sum256(one[:])
		mix := sha256.Sum256(append(append([]byte(nil), two[:]...), salt...))
		for i := range mix {
			mix[i] ^= one[i]
		}
		return mix[:], nil
	}
	return nil, fmt.Errorf("%w: authentication method is not supported", ErrRefused)
}

// Upstream logs in to the server on conn. TLS is started before the user name
// or anything derived from the password is sent. On error the connection is not
// usable and the caller must close it.
func Upstream(ctx context.Context, conn net.Conn, cfg Config) (_ *Server, retErr error) {
	if conn == nil {
		return nil, fmt.Errorf("%w: no connection", ErrRefused)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() && retErr == nil {
			retErr = ctx.Err()
		}
	}()

	p, err := readPacket(conn, 0)
	if err != nil {
		return nil, err
	}
	if p[0] == 0xff {
		return nil, serverError(p)
	}
	g, err := parseGreeting(p)
	if err != nil {
		return nil, err
	}
	required := clientProtocol41 | clientSSL | clientSecureConnection | clientPluginAuth
	if g.capabilities&required != required {
		return nil, fmt.Errorf("%w: the server lacks TLS or protocol 4.1", ErrRefused)
	}
	caps := required | clientLongPassword | (g.capabilities & (clientLongFlag | clientTransactions | clientMultiResults))
	if cfg.Database != "" {
		if g.capabilities&clientConnectWithDB == 0 {
			return nil, fmt.Errorf("%w: the server cannot select a database at login", ErrRefused)
		}
		caps |= clientConnectWithDB
	}
	head := binary.LittleEndian.AppendUint32(nil, caps)
	head = binary.LittleEndian.AppendUint32(head, maxPayload)
	head = append(head, charsetUTF8)
	head = append(head, make([]byte, 23)...)
	if err := writePacket(conn, 1, head); err != nil {
		return nil, err
	}
	tlsCfg := cfg.TLS.Clone()
	tlsCfg.MinVersion = max(tlsCfg.MinVersion, tls.VersionTLS12)
	tc := tls.Client(conn, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: TLS verification or handshake failed", ErrRefused)
	}

	plugin := g.plugin
	auth, err := scramble(plugin, cfg.Password, g.salt)
	if err != nil {
		return nil, err
	}
	resp := append(append([]byte(nil), head...), cfg.User...)
	resp = append(resp, 0, byte(len(auth)))
	resp = append(resp, auth...)
	if cfg.Database != "" {
		resp = append(append(resp, cfg.Database...), 0)
	}
	resp = append(append(resp, plugin...), 0)
	if err := writePacket(tc, 2, resp); err != nil {
		return nil, err
	}
	if err := finishLogin(tc, 3, plugin, cfg.Password); err != nil {
		return nil, err
	}
	if err := tc.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &Server{Conn: tc, Version: g.version}, nil
}

// finishLogin reads until the server accepts. Each of the method switch and the
// extra authentication step is allowed once.
func finishLogin(c io.ReadWriter, seq uint8, plugin, password string) error {
	var switched, more bool
	for {
		p, err := readPacket(c, seq)
		if err != nil {
			return err
		}
		switch {
		case p[0] == 0x00:
			return nil
		case p[0] == 0xff:
			return serverError(p)
		case p[0] == 0xfe && !switched && !more:
			switched = true
			b := &buffer{b: p[1:]}
			plugin = b.cstring()
			if b.bad || len(b.b) != 21 || b.b[20] != 0 {
				return ErrMalformed
			}
			auth, err := scramble(plugin, password, b.b[:20])
			if err != nil {
				return err
			}
			if err := writePacket(c, seq+1, auth); err != nil {
				return err
			}
			seq += 2
		case p[0] == 0x01 && !more && plugin == cachingPlugin && len(p) == 2 && p[1] == 3:
			// Fast authentication succeeded; OK follows.
			more = true
			seq++
		case p[0] == 0x01 && !more && plugin == cachingPlugin && len(p) == 2 && p[1] == 4:
			// Full authentication: the password itself, on the verified TLS
			// connection.
			more = true
			if err := writePacket(c, seq+1, append([]byte(password), 0)); err != nil {
				return err
			}
			seq += 2
		default:
			return fmt.Errorf("%w: unexpected authentication request", ErrRefused)
		}
	}
}

// serverError passes on the error number only; the text is server controlled.
func serverError(p []byte) error {
	if len(p) < 3 {
		return ErrServer
	}
	return fmt.Errorf("%w (error %d)", ErrServer, binary.LittleEndian.Uint16(p[1:]))
}
