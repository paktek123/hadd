// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package upstreamauth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/text/secure/precis"
)

const (
	// The iteration count comes from the server. The lower bound is the minimum
	// of RFC 7677 and the upper bound limits the work a server can demand.
	minIterations = 4096
	maxIterations = 1_000_000

	// gs2Header says the client does not use channel binding.
	gs2Header = "n,,"
)

// scramClient is the client side of one SCRAM-SHA-256 exchange (RFC 5802).
type scramClient struct {
	password    string
	nonce       string
	firstBare   string
	expectedSig []byte
}

func newScramClient(password string) (*scramClient, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("postgres login: generating nonce: %w", err)
	}
	// PostgreSQL applies SASLprep and uses the bytes as they are when that
	// fails.
	if prepared, err := precis.OpaqueString.String(password); err == nil {
		password = prepared
	}
	nonce := base64.RawStdEncoding.EncodeToString(raw)
	// PostgreSQL takes the user name from the startup message.
	return &scramClient{password: password, nonce: nonce, firstBare: "n=,r=" + nonce}, nil
}

func (c *scramClient) clientFirst() []byte { return []byte(gs2Header + c.firstBare) }

func (c *scramClient) sentFinal() bool { return c.expectedSig != nil }

// clientFinal answers the server's first message.
func (c *scramClient) clientFinal(serverFirst []byte) ([]byte, error) {
	first := string(serverFirst)
	parts := strings.Split(first, ",")
	if len(parts) < 3 || !strings.HasPrefix(parts[0], "r=") || !strings.HasPrefix(parts[1], "s=") || !strings.HasPrefix(parts[2], "i=") {
		return nil, refused("malformed SCRAM challenge")
	}
	nonce := parts[0][2:]
	if !strings.HasPrefix(nonce, c.nonce) || len(nonce) == len(c.nonce) {
		return nil, refused("the SCRAM nonce does not extend the client nonce")
	}
	salt, err := base64.StdEncoding.DecodeString(parts[1][2:])
	if err != nil || len(salt) == 0 {
		return nil, refused("malformed SCRAM salt")
	}
	iterations, err := strconv.Atoi(parts[2][2:])
	if err != nil || iterations < minIterations || iterations > maxIterations {
		return nil, refused("the SCRAM iteration count is outside %d to %d", minIterations, maxIterations)
	}

	salted, err := pbkdf2.Key(sha256.New, c.password, salt, iterations, sha256.Size)
	if err != nil {
		return nil, refused("cannot derive the SCRAM key")
	}
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)

	withoutProof := "c=" + base64.StdEncoding.EncodeToString([]byte(gs2Header)) + ",r=" + nonce
	authMessage := c.firstBare + "," + first + "," + withoutProof

	proof := hmacSHA256(storedKey[:], authMessage)
	for i := range proof {
		proof[i] ^= clientKey[i]
	}
	c.expectedSig = hmacSHA256(hmacSHA256(salted, "Server Key"), authMessage)

	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

// verify checks that the server knows the password too.
func (c *scramClient) verify(serverFinal []byte) error {
	value, _, _ := strings.Cut(string(serverFinal), ",")
	encoded, ok := strings.CutPrefix(value, "v=")
	if !ok {
		return refused("the server sent no SCRAM signature")
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || c.expectedSig == nil || !hmac.Equal(sig, c.expectedSig) {
		return refused("the SCRAM server signature does not match")
	}
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
