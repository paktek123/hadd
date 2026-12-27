// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package nla

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// version is the CredSSP version offered. Versions below minVersion bind
	// the public key in a way that can be abused (CVE-2018-0886).
	version    = 6
	minVersion = 5
	maxRequest = 64 * 1024

	clientHashLabel = "CredSSP Client-To-Server Binding Hash\x00"
	serverHashLabel = "CredSSP Server-To-Client Binding Hash\x00"
)

type negoToken struct {
	Token []byte `asn1:"explicit,tag:0"`
}

type tsRequest struct {
	Version     int         `asn1:"explicit,tag:0"`
	NegoTokens  []negoToken `asn1:"optional,explicit,tag:1"`
	AuthInfo    []byte      `asn1:"optional,explicit,tag:2"`
	PubKeyAuth  []byte      `asn1:"optional,explicit,tag:3"`
	ErrorCode   int         `asn1:"optional,explicit,tag:4"`
	ClientNonce []byte      `asn1:"optional,explicit,tag:5"`
}

type passwordCreds struct {
	Domain   []byte `asn1:"explicit,tag:0"`
	User     []byte `asn1:"explicit,tag:1"`
	Password []byte `asn1:"explicit,tag:2"`
}

type tsCredentials struct {
	Type        int    `asn1:"explicit,tag:0"`
	Credentials []byte `asn1:"explicit,tag:1"`
}

// Credential is the injected sign-in.
type Credential struct {
	User     string
	Domain   string
	Password string
}

func (c Credential) validate() error {
	switch {
	case c.User == "" || c.Password == "":
		return fmt.Errorf("%w: no user name or password", ErrRefused)
	case strings.ContainsRune(c.User, 0), strings.ContainsRune(c.Domain, 0), strings.ContainsRune(c.Password, 0):
		return fmt.Errorf("%w: a sign-in value contains NUL", ErrRefused)
	case len(c.User) > 256, len(c.Domain) > 256, len(c.Password) > 1024:
		return fmt.Errorf("%w: a sign-in value is too long", ErrRefused)
	}
	return nil
}

// Authenticate signs in on conn, which must be a TLS connection that verified
// the server's certificate. On error the connection is not usable and the
// caller must close it.
func Authenticate(ctx context.Context, conn *tls.Conn, cred Credential) (retErr error) {
	if conn == nil {
		return fmt.Errorf("%w: no connection", ErrRefused)
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return fmt.Errorf("%w: the server certificate was not verified", ErrRefused)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() && retErr == nil {
			retErr = ctx.Err()
		}
	}()
	key, err := subjectPublicKey(state.PeerCertificates[0])
	if err != nil {
		return err
	}
	return exchange(conn, key, cred, rand.Reader)
}

// subjectPublicKey is the key CredSSP binds: the bit string of the
// certificate's SubjectPublicKeyInfo.
func subjectPublicKey(cert *x509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm asn1.RawValue
		Key       asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 || len(spki.Key.Bytes) == 0 {
		return nil, fmt.Errorf("%w: unreadable server certificate", ErrRefused)
	}
	return spki.Key.Bytes, nil
}

func bindingHash(label string, nonce, key []byte) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(nonce)
	h.Write(key)
	return h.Sum(nil)
}

func send(w io.Writer, r tsRequest) error {
	b, err := asn1.Marshal(r)
	if err != nil {
		return ErrMalformed
	}
	_, err = w.Write(b)
	return err
}

// receive reads one DER encoded TSRequest.
func receive(r io.Reader) (tsRequest, error) {
	var out tsRequest
	head := make([]byte, 2, 6)
	if _, err := io.ReadFull(r, head); err != nil || head[0] != 0x30 {
		return out, ErrMalformed
	}
	n := int(head[1])
	if n >= 0x80 {
		size := n & 0x7f
		if size < 1 || size > 3 {
			return out, ErrMalformed
		}
		head = head[:2+size]
		if _, err := io.ReadFull(r, head[2:]); err != nil {
			return out, ErrMalformed
		}
		n = 0
		for _, c := range head[2:] {
			n = n<<8 | int(c)
		}
	}
	if n > maxRequest {
		return out, ErrMalformed
	}
	body := make([]byte, len(head)+n)
	copy(body, head)
	if _, err := io.ReadFull(r, body[len(head):]); err != nil {
		return out, ErrMalformed
	}
	rest, err := asn1.Unmarshal(body, &out)
	if err != nil || len(rest) != 0 {
		return out, ErrMalformed
	}
	if out.ErrorCode != 0 {
		return out, fmt.Errorf("%w (status 0x%08x)", ErrServer, uint32(out.ErrorCode))
	}
	if out.Version < minVersion {
		return out, fmt.Errorf("%w: the server's CredSSP version is too old", ErrRefused)
	}
	return out, nil
}

func exchange(c io.ReadWriter, publicKey []byte, cred Credential, random io.Reader) error {
	if err := cred.validate(); err != nil {
		return err
	}
	// client challenge, session key and binding nonce
	buf := make([]byte, 8+16+32)
	if _, err := io.ReadFull(random, buf); err != nil {
		return fmt.Errorf("%w: no random data", ErrRefused)
	}
	clientChallenge, sessionKey, nonce := buf[:8], buf[8:24], buf[24:]

	negotiate := negotiateMessage()
	if err := send(c, tsRequest{Version: version, NegoTokens: []negoToken{{negotiate}}}); err != nil {
		return err
	}
	res, err := receive(c)
	if err != nil {
		return err
	}
	if len(res.NegoTokens) != 1 {
		return ErrMalformed
	}
	raw := res.NegoTokens[0].Token
	ch, err := parseChallenge(raw)
	if err != nil {
		return err
	}
	auth, err := authenticate(cred.User, cred.Domain, cred.Password, negotiate, raw, ch, clientChallenge, sessionKey)
	if err != nil {
		return err
	}
	out, err := newSealer(sessionKey, clientToServer)
	if err != nil {
		return err
	}
	in, err := newSealer(sessionKey, serverToClient)
	if err != nil {
		return err
	}
	if err := send(c, tsRequest{
		Version: version, NegoTokens: []negoToken{{auth}},
		PubKeyAuth: out.seal(bindingHash(clientHashLabel, nonce, publicKey)), ClientNonce: nonce,
	}); err != nil {
		return err
	}
	res, err = receive(c)
	if err != nil {
		return err
	}
	proof, err := in.open(res.PubKeyAuth)
	if err != nil || subtle.ConstantTimeCompare(proof, bindingHash(serverHashLabel, nonce, publicKey)) != 1 {
		return fmt.Errorf("%w: the server did not prove itself", ErrRefused)
	}

	creds, err := asn1.Marshal(passwordCreds{utf16le(cred.Domain), utf16le(cred.User), utf16le(cred.Password)})
	if err != nil {
		return ErrMalformed
	}
	all, err := asn1.Marshal(tsCredentials{Type: 1, Credentials: creds})
	if err != nil {
		return ErrMalformed
	}
	return send(c, tsRequest{Version: version, AuthInfo: out.seal(all)})
}
