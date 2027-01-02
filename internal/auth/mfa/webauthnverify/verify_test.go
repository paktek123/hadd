// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package webauthnverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rpId   = "hadd.example.com"
	origin = "https://hadd.example.com"
	// User present and user verified, and with attested credential data.
	flagsUP, flagsUV, flagsAT = 0x01, 0x04, 0x40
)

var b64 = base64.RawURLEncoding.EncodeToString

// ceremony is a software security key and the browser in front of it.
type ceremony struct {
	key       *ecdsa.PrivateKey
	id        []byte
	challenge []byte
	origin    string
	rpId      string
	kind      string
	flags     byte
	counter   uint32
	cross     bool
}

func newCeremony(t *testing.T) ceremony {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return ceremony{
		key: key, id: []byte("fake-credential-id"), challenge: bytes.Repeat([]byte{7}, ChallengeSize),
		origin: origin, rpId: rpId, flags: flagsUP | flagsUV,
	}
}

func (c ceremony) clientData(t *testing.T, kind string) []byte {
	if c.kind != "" {
		kind = c.kind
	}
	b, err := json.Marshal(map[string]any{"type": kind, "challenge": b64(c.challenge), "origin": c.origin, "crossOrigin": c.cross})
	require.NoError(t, err)
	return b
}

func (c ceremony) authData(flags byte) []byte {
	h := sha256.Sum256([]byte(c.rpId))
	return binary.BigEndian.AppendUint32(append(h[:], flags), c.counter)
}

func (c ceremony) response(t *testing.T, fields map[string]string) []byte {
	b, err := json.Marshal(map[string]any{"id": b64(c.id), "rawId": b64(c.id), "type": "public-key", "response": fields})
	require.NoError(t, err)
	return b
}

func (c ceremony) create(t *testing.T) []byte {
	pub, err := c.key.PublicKey.Bytes()
	require.NoError(t, err)
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	require.NoError(t, err)
	data := append(c.authData(c.flags|flagsAT), make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(c.id)))
	data = append(append(data, c.id...), cose...)
	obj, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	require.NoError(t, err)
	return c.response(t, map[string]string{"clientDataJSON": b64(c.clientData(t, "webauthn.create")), "attestationObject": b64(obj)})
}

func (c ceremony) get(t *testing.T) []byte {
	client := c.clientData(t, "webauthn.get")
	data := c.authData(c.flags)
	h := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(data), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
	require.NoError(t, err)
	return c.response(t, map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig)})
}

// wrong are the changes that must be refused in both ceremonies.
var wrong = map[string]func(*ceremony){
	"foreign origin":       func(c *ceremony) { c.origin = "https://evil.example.net" },
	"unlisted subdomain":   func(c *ceremony) { c.origin = "https://other.hadd.example.com" },
	"wrong rp id hash":     func(c *ceremony) { c.rpId = "example.com" },
	"no user presence":     func(c *ceremony) { c.flags = flagsUV },
	"no user verification": func(c *ceremony) { c.flags = flagsUP },
	"another challenge":    func(c *ceremony) { c.challenge = bytes.Repeat([]byte{8}, ChallengeSize) },
	"wrong ceremony":       func(c *ceremony) { c.kind = "webauthn.other" },
	"cross origin":         func(c *ceremony) { c.cross = true },
}

func TestRegisterAndAssert(t *testing.T) {
	rp, err := New(rpId, []string{origin})
	require.NoError(t, err)
	good := newCeremony(t)

	cred, err := rp.Register(good.challenge, good.create(t))
	require.NoError(t, err)
	assert.Equal(t, good.id, cred.ID)
	n, err := rp.Assert(good.challenge, good.get(t), *cred)
	require.NoError(t, err, "a synced passkey reports zero")
	assert.Zero(t, n)

	for name, change := range wrong {
		t.Run(name, func(t *testing.T) {
			c := good
			change(&c)
			_, err := rp.Register(good.challenge, c.create(t))
			assert.ErrorIs(t, err, ErrVerification)
			_, err = rp.Assert(good.challenge, c.get(t), *cred)
			assert.ErrorIs(t, err, ErrVerification)
		})
	}

	t.Run("another key or credential", func(t *testing.T) {
		other := newCeremony(t)
		_, err := rp.Assert(good.challenge, other.get(t), *cred)
		assert.ErrorIs(t, err, ErrVerification)
		other = good
		other.id = []byte("another-credential")
		_, err = rp.Assert(good.challenge, other.get(t), *cred)
		assert.ErrorIs(t, err, ErrVerification)
	})

	t.Run("counter", func(t *testing.T) {
		stored := *cred
		stored.SignCount = 5
		for counter, want := range map[uint32]error{6: nil, 5: ErrCounter, 4: ErrCounter, 0: ErrCounter} {
			c := good
			c.counter = counter
			_, err := rp.Assert(good.challenge, c.get(t), stored)
			assert.ErrorIs(t, err, want, "counter %d", counter)
		}
	})

	t.Run("no response", func(t *testing.T) {
		for _, r := range [][]byte{nil, []byte("{}"), []byte("not json"), make([]byte, MaxResponseSize+1)} {
			_, err := rp.Register(good.challenge, r)
			assert.ErrorIs(t, err, ErrVerification)
			_, err = rp.Assert(good.challenge, r, *cred)
			assert.ErrorIs(t, err, ErrVerification)
		}
	})
}

func TestNew(t *testing.T) {
	for _, ok := range [][]string{
		{"hadd.example.com", "https://hadd.example.com"},
		{"example.com", "https://hadd.example.com:8443"},
		{"localhost", "http://localhost:9200"},
	} {
		_, err := New(ok[0], ok[1:])
		assert.NoError(t, err, ok)
	}
	for _, bad := range [][]string{
		{"hadd.example.com"},
		{"", "https://hadd.example.com"},
		{"192.0.2.1", "https://192.0.2.1"},
		{"Example.com", "https://example.com"},
		{"example.com:443", "https://example.com"},
		{"https://example.com", "https://example.com"},
		{"example.com", "http://example.com"},
		{"example.com", "https://example.net"},
		{"example.com", "https://badexample.com"},
		{"example.com", "https://*.example.com"},
		{"example.com", "https://example.com/"},
		{"example.com", "https://user@example.com"},
		{"example.com", "https://example.com:443"},
		{"example.com", "https://example.com:"},
		append([]string{"example.com"}, make([]string, MaxOrigins+1)...),
	} {
		_, err := New(bad[0], bad[1:])
		assert.ErrorIs(t, err, ErrSettings, bad)
	}
}

func TestOptions(t *testing.T) {
	rp, err := New(rpId, []string{origin})
	require.NoError(t, err)
	challenge := bytes.Repeat([]byte{7}, ChallengeSize)

	got, err := rp.CreationOptions(challenge, []byte("acct_fake"), "alice", [][]byte{[]byte("old")})
	require.NoError(t, err)
	for _, want := range []string{
		`"attestation":"none"`, `"userVerification":"required"`, `"id":"hadd.example.com"`,
		`"challenge":"` + b64(challenge) + `"`, `"excludeCredentials":[{"type":"public-key","id":"` + b64([]byte("old")) + `"}]`, `"alg":-7`,
	} {
		assert.Contains(t, string(got), want)
	}
	got, err = rp.RequestOptions(challenge, [][]byte{[]byte("old")})
	require.NoError(t, err)
	assert.Contains(t, string(got), `"userVerification":"required"`)
	assert.Contains(t, string(got), `"rpId":"hadd.example.com"`)

	_, err = rp.CreationOptions(challenge[:16], []byte("a"), "alice", nil)
	assert.Error(t, err)
	_, err = rp.RequestOptions(challenge, nil)
	assert.Error(t, err, "an empty list would let any discoverable key answer")
}
