// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
)

// The data of a chunk of a recording is
//
//	version (1 byte) | nonce (12 bytes) | AES-256-GCM ciphertext and tag
//
// The key is derived from the BSR key of the recording, which is stored only
// wrapped by the worker's bsr KMS. The additional data names the session, the
// connection, the direction and the position of the packet in its direction,
// so a chunk moved, repeated or copied from elsewhere does not open.
const (
	sealVersion = 1
	nonceSize   = 12
	tagSize     = 16

	// sealOverhead is what sealing adds to a packet.
	sealOverhead = 1 + nonceSize + tagSize

	// MaxPlaintextSize is the most packet bytes of one chunk.
	MaxPlaintextSize = MaxPacketSize - sealOverhead

	keyLabel = "hadd brdp data v1"
)

var (
	// ErrSealKey is returned when the recording has no usable BSR key.
	ErrSealKey = errors.New("rdp: no usable recording key")
	// ErrSealed is returned for chunk data that does not open. It never
	// carries any of the data.
	ErrSealed = errors.New("rdp: chunk data does not open")
)

// Cipher encrypts and decrypts the chunk data of one recorded connection. It
// is safe for concurrent use.
type Cipher struct {
	aead      cipher.AEAD
	sessionId string
	connId    string
}

// NewCipher returns the Cipher of connectionId of the recording of sessionId.
// keys must hold the unwrapped BSR key.
func NewCipher(keys *kms.Keys, sessionId, connectionId string) (*Cipher, error) {
	if keys == nil || keys.BsrKey == nil || len(keys.BsrKey.Key) != 32 {
		return nil, ErrSealKey
	}
	if sessionId == "" || connectionId == "" {
		return nil, fmt.Errorf("rdp.NewCipher: missing session or connection id: %w", bsr.ErrInvalidParameter)
	}
	mac := hmac.New(sha256.New, keys.BsrKey.Key)
	mac.Write([]byte(keyLabel))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, ErrSealKey
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrSealKey
	}
	return &Cipher{aead: aead, sessionId: sessionId, connId: connectionId}, nil
}

func (c *Cipher) additional(d bsr.Direction, seq uint64) []byte {
	out := append([]byte(keyLabel), 0)
	out = append(append(out, c.sessionId...), 0)
	out = append(append(out, c.connId...), 0, byte(d))
	return binary.BigEndian.AppendUint64(out, seq)
}

// Seal returns the chunk data of the packet at position seq, counted from zero,
// of direction d.
func (c *Cipher) Seal(d bsr.Direction, seq uint64, packet []byte) ([]byte, error) {
	if !bsr.ValidDirection(d) || len(packet) == 0 || len(packet) > MaxPlaintextSize {
		return nil, fmt.Errorf("rdp.(Cipher).Seal: invalid packet or direction: %w", bsr.ErrInvalidParameter)
	}
	out := make([]byte, 1, len(packet)+sealOverhead)
	out[0] = sealVersion
	// NewGCMWithRandomNonce puts the nonce in front of the ciphertext.
	return c.aead.Seal(out, nil, packet, c.additional(d, seq)), nil
}

// Open returns the packet of the chunk data at position seq of direction d.
func (c *Cipher) Open(d bsr.Direction, seq uint64, data []byte) ([]byte, error) {
	if !bsr.ValidDirection(d) || len(data) <= sealOverhead || data[0] != sealVersion {
		return nil, ErrSealed
	}
	out, err := c.aead.Open(nil, nil, data[1:], c.additional(d, seq))
	if err != nil {
		return nil, ErrSealed
	}
	return out, nil
}
