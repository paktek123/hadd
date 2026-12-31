// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package bsr

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/paktek123/hadd/internal/storage"
)

// In a chunk file whose header says SealedEncryption, the data of every chunk
// but the header and the end chunk is
//
//	version (1 byte) | nonce (12 bytes) | AES-256-GCM ciphertext and tag
//
// The key is derived from the BSR key of the recording, which is stored only
// wrapped by the bsr KMS. The additional data names the session, the
// connection, the channel, the file, the chunk type and the position of the
// chunk in its file, so a chunk moved, repeated or copied from elsewhere does
// not open. A file of a connection, not of one of its channels, has
// connectionChannelId in the place of the channel.
const (
	sealVersion = 1
	// sealOverhead is what sealing adds to the data of a chunk.
	sealOverhead = 1 + 12 + 16

	sealKeyLabel = "hadd bsr channel data v1"

	// connectionChannelId is no channel's id: a channel id is part of a file
	// name, so it has no slash.
	connectionChannelId = "/"
)

var (
	// ErrSealKey is returned when the recording has no usable BSR key.
	ErrSealKey = errors.New("bsr: no usable recording key")
	// ErrSealed is returned for chunk data that does not open. It never
	// carries any of the data.
	ErrSealed = errors.New("bsr: chunk data does not open")
)

// ChunkSealer encrypts or decrypts the chunk data of one chunk file, in the
// order of the file. One is used for one pass over the file. It is not safe for
// concurrent use.
type ChunkSealer struct {
	aead   cipher.AEAD
	prefix []byte
	seq    uint64
}

// WithChunkSealer gives a ChunkEncoder or ChunkDecoder the sealer of the file
// it writes or reads.
func WithChunkSealer(s *ChunkSealer) Option {
	return func(o *options) {
		o.withChunkSealer = s
	}
}

func newChunkSealer(key []byte, sessionId, connectionId, channelId, fileName string) (*ChunkSealer, error) {
	const op = "bsr.newChunkSealer"
	if len(key) != 32 {
		return nil, fmt.Errorf("%s: %w", op, ErrSealKey)
	}
	prefix := []byte(sealKeyLabel)
	for _, part := range []string{sessionId, connectionId, channelId, fileName} {
		if part == "" {
			return nil, fmt.Errorf("%s: missing id or file name: %w", op, ErrInvalidParameter)
		}
		prefix = append(append(prefix, 0), part...)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(sealKeyLabel))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, ErrSealKey)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, ErrSealKey)
	}
	return &ChunkSealer{aead: aead, prefix: append(prefix, 0)}, nil
}

func (s *ChunkSealer) additional(t ChunkType) []byte {
	out := append(append([]byte(nil), s.prefix...), t...)
	return binary.BigEndian.AppendUint64(out, s.seq)
}

// seal returns the data of the next chunk of the file.
func (s *ChunkSealer) seal(t ChunkType, data []byte) []byte {
	out := make([]byte, 1, len(data)+sealOverhead)
	out[0] = sealVersion
	// NewGCMWithRandomNonce puts the nonce in front of the ciphertext.
	out = s.aead.Seal(out, nil, data, s.additional(t))
	s.seq++
	return out
}

// open returns the plaintext of the data of the next chunk of the file.
func (s *ChunkSealer) open(t ChunkType, data []byte) ([]byte, error) {
	if len(data) < sealOverhead || data[0] != sealVersion {
		return nil, ErrSealed
	}
	out, err := s.aead.Open(nil, nil, data[1:], s.additional(t))
	if err != nil {
		return nil, ErrSealed
	}
	s.seq++
	return out, nil
}

// CanSealChunks reports whether the session holds the key that sealing the
// data of its connections and channels needs.
func (s *Session) CanSealChunks() bool {
	return s != nil && s.container != nil && s.keys != nil && s.keys.BsrKey != nil && len(s.keys.BsrKey.Key) == 32
}

// MessagesSealer returns the sealer to write or read the messages file that the
// connection itself holds in direction dir, for a protocol without channels.
func (c *Connection) MessagesSealer(dir Direction) (*ChunkSealer, error) {
	if c.container == nil || c.keys == nil || c.keys.BsrKey == nil || c.session == nil || c.session.Meta == nil || c.Meta == nil {
		return nil, ErrSealKey
	}
	return newChunkSealer(c.keys.BsrKey.Key, c.session.Meta.Id, c.Meta.Id, connectionChannelId, fmt.Sprintf(messagesFileNameTemplate, dir.String()))
}

// OpenMessageScanner reads the sealed messages file that the connection itself
// holds in direction dir. The file is checked against the signed checksum of
// the connection, which is known to hold once the scanner reaches its end.
func (c *Connection) OpenMessageScanner(ctx context.Context, dir Direction) (*ChunkScanner, error) {
	const op = "bsr.(Connection).OpenMessageScanner"
	sealer, err := c.MessagesSealer(dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	name := fmt.Sprintf(messagesFileNameTemplate, dir.String())
	sum, err := c.container.shaSums.Sum(name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	file, err := c.container.container.OpenFile(ctx, name, storage.WithFileAccessMode(storage.ReadOnly))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	scanner, err := NewChunkScanner(ctx, file, WithSha256Sum(sum), WithChunkSealer(sealer))
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return scanner, nil
}

func (c *Channel) chunkSealer(fileName string) (*ChunkSealer, error) {
	if c.container == nil || c.keys == nil || c.keys.BsrKey == nil || c.Meta == nil {
		return nil, ErrSealKey
	}
	return newChunkSealer(c.keys.BsrKey.Key, c.sessionId, c.connectionId, c.Meta.Id, fileName)
}

// MessagesSealer returns the sealer to write the messages file of direction dir.
func (c *Channel) MessagesSealer(dir Direction) (*ChunkSealer, error) {
	return c.chunkSealer(fmt.Sprintf(messagesFileNameTemplate, dir.String()))
}

// RequestsSealer returns the sealer to write the requests file of direction dir.
func (c *Channel) RequestsSealer(dir Direction) (*ChunkSealer, error) {
	return c.chunkSealer(fmt.Sprintf(requestsFileNameTemplate, dir.String()))
}
