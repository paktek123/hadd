// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package nla performs Network Level Authentication from the worker to an RDP
// server: CredSSP (MS-CSSP) with NTLMv2 (MS-NLMP), using the injected
// credential. Nothing calls it yet.
//
// NTLMv2 is weaker than Kerberos. A server or account that forbids NTLM cannot
// be used. As with any NLA sign-in, CredSSP ends by handing the password itself
// to the server, so it runs only on a TLS connection whose certificate was
// verified, and only after the server has proved that it knows the password
// hash and saw the same certificate.
//
// It fails closed, and no error contains the password or text from the server.
package nla

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NTLMv2 (MS-NLMP) requires MD4; there is no alternative.
)

var (
	// ErrRefused means a side asked for, or did, something that is not
	// accepted.
	ErrRefused = errors.New("rdp authentication refused")
	// ErrServer means the server answered with an error.
	ErrServer = errors.New("rdp server rejected the authentication")
	// ErrMalformed means a message did not follow the protocol.
	ErrMalformed = errors.New("malformed rdp authentication message")
)

const (
	flagUnicode   uint32 = 0x00000001
	flagTarget    uint32 = 0x00000004
	flagSign      uint32 = 0x00000010
	flagSeal      uint32 = 0x00000020
	flagNTLM      uint32 = 0x00000200
	flagAlways    uint32 = 0x00008000
	flagExtended  uint32 = 0x00080000
	flagInfo      uint32 = 0x00800000
	flag128       uint32 = 0x20000000
	flagKeyExch   uint32 = 0x40000000
	requiredFlags        = flagUnicode | flagSign | flagSeal | flagExtended | flagInfo | flag128 | flagKeyExch
	clientFlags          = requiredFlags | flagTarget | flagNTLM | flagAlways

	avEOL       = 0
	avFlags     = 6
	avTimestamp = 7
	avFlagMIC   = 2

	authHeader = 88
	micOffset  = 72
)

var signature = []byte("NTLMSSP\x00")

func utf16le(s string) []byte {
	var out []byte
	for _, r := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ntowfv2 is the NTLMv2 password key.
func ntowfv2(user, domain, password string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

func rc4Once(key, data []byte) ([]byte, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, ErrRefused
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out, nil
}

func negotiateMessage() []byte {
	b := append([]byte(nil), signature...)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, clientFlags)
	return append(b, make([]byte, 16)...) // no domain or workstation
}

type challenge struct {
	flags     uint32
	nonce     []byte
	info      []byte // AV pairs without the terminator and MsvAvFlags
	timestamp []byte
}

func parseChallenge(m []byte) (challenge, error) {
	var c challenge
	if len(m) < 48 || string(m[:8]) != string(signature) || binary.LittleEndian.Uint32(m[8:]) != 2 {
		return c, ErrMalformed
	}
	c.flags = binary.LittleEndian.Uint32(m[20:])
	if c.flags&requiredFlags != requiredFlags {
		return c, ErrRefused
	}
	c.nonce = m[24:32]
	n, off := int(binary.LittleEndian.Uint16(m[40:])), uint64(binary.LittleEndian.Uint32(m[44:]))
	if off < 48 || off+uint64(n) > uint64(len(m)) {
		return c, ErrMalformed
	}
	pairs := m[off : off+uint64(n)]
	for {
		if len(pairs) < 4 {
			return c, ErrMalformed
		}
		id, size := binary.LittleEndian.Uint16(pairs), int(binary.LittleEndian.Uint16(pairs[2:]))
		if len(pairs) < 4+size {
			return c, ErrMalformed
		}
		if id == avEOL {
			break
		}
		if id == avTimestamp {
			if size != 8 {
				return c, ErrMalformed
			}
			c.timestamp = pairs[4:12]
		}
		if id != avFlags {
			c.info = append(c.info, pairs[:4+size]...)
		}
		pairs = pairs[4+size:]
	}
	// Without a timestamp the message integrity check does not apply.
	if c.timestamp == nil {
		return c, ErrRefused
	}
	return c, nil
}

// ntResponse computes the NTLMv2 response and the session base key.
func ntResponse(key, serverNonce, clientNonce, timestamp, info []byte) (response, baseKey []byte) {
	temp := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	temp = append(temp, timestamp...)
	temp = append(temp, clientNonce...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, info...)
	temp = append(temp, 0, 0, 0, 0) // the terminator of the AV pairs
	temp = append(temp, 0, 0, 0, 0)
	proof := hmacMD5(key, serverNonce, temp)
	return append(proof, temp...), hmacMD5(key, proof)
}

// authenticate builds the AUTHENTICATE message. sessionKey and clientNonce are
// random.
func authenticate(user, domain, password string, negotiate, raw []byte, c challenge, clientNonce, sessionKey []byte) ([]byte, error) {
	info := binary.LittleEndian.AppendUint16(append([]byte(nil), c.info...), avFlags)
	info = binary.LittleEndian.AppendUint16(info, 4)
	info = binary.LittleEndian.AppendUint32(info, avFlagMIC)
	nt, base := ntResponse(ntowfv2(user, domain, password), c.nonce, clientNonce, c.timestamp, info)
	encrypted, err := rc4Once(base, sessionKey)
	if err != nil {
		return nil, err
	}
	head := make([]byte, authHeader)
	copy(head, signature)
	binary.LittleEndian.PutUint32(head[8:], 3)
	var payload []byte
	for _, f := range []struct {
		at    int
		value []byte
	}{
		{12, make([]byte, 24)}, // no LM response
		{20, nt},
		{28, utf16le(domain)},
		{36, utf16le(user)},
		{44, nil},
		{52, encrypted},
	} {
		if len(f.value) > 0xffff {
			return nil, ErrRefused
		}
		binary.LittleEndian.PutUint16(head[f.at:], uint16(len(f.value)))
		binary.LittleEndian.PutUint16(head[f.at+2:], uint16(len(f.value)))
		binary.LittleEndian.PutUint32(head[f.at+4:], uint32(authHeader+len(payload)))
		payload = append(payload, f.value...)
	}
	binary.LittleEndian.PutUint32(head[60:], clientFlags&c.flags)
	msg := append(head, payload...)
	copy(msg[micOffset:], hmacMD5(sessionKey, negotiate, raw, msg))
	return msg, nil
}

// sealer protects the messages of one direction.
type sealer struct {
	sign   []byte
	cipher *rc4.Cipher
	seq    uint32
}

func newSealer(sessionKey []byte, direction string) (*sealer, error) {
	key := func(use string) []byte {
		h := md5.New()
		h.Write(sessionKey)
		h.Write([]byte("session key to " + direction + " " + use + " key magic constant\x00"))
		return h.Sum(nil)
	}
	c, err := rc4.NewCipher(key("sealing"))
	if err != nil {
		return nil, ErrRefused
	}
	return &sealer{sign: key("signing"), cipher: c}, nil
}

const (
	clientToServer = "client-to-server"
	serverToClient = "server-to-client"
)

func (s *sealer) checksum(plain []byte) (seq [4]byte, sum []byte) {
	binary.LittleEndian.PutUint32(seq[:], s.seq)
	s.seq++
	return seq, hmacMD5(s.sign, seq[:], plain)[:8]
}

// seal returns the signature followed by the encrypted message.
func (s *sealer) seal(plain []byte) []byte {
	enc := make([]byte, len(plain))
	s.cipher.XORKeyStream(enc, plain)
	seq, sum := s.checksum(plain)
	s.cipher.XORKeyStream(sum, sum)
	out := append([]byte{1, 0, 0, 0}, sum...)
	return append(append(out, seq[:]...), enc...)
}

// open checks and decrypts what seal of the other side produced.
func (s *sealer) open(m []byte) ([]byte, error) {
	if len(m) < 16 {
		return nil, ErrMalformed
	}
	plain := make([]byte, len(m)-16)
	s.cipher.XORKeyStream(plain, m[16:])
	seq, sum := s.checksum(plain)
	s.cipher.XORKeyStream(sum, sum)
	want := append(append([]byte{1, 0, 0, 0}, sum...), seq[:]...)
	if !hmac.Equal(want, m[:16]) {
		return nil, ErrRefused
	}
	return plain, nil
}
