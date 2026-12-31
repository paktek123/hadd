// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package upstreamauth

import "strings"

// SCRAM is the client side of one SCRAM-SHA-256 exchange, for protocols that
// carry it in their own messages. It applies the same bounds as the PostgreSQL
// login.
type SCRAM struct{ c *scramClient }

// NewSCRAM starts an exchange for user.
func NewSCRAM(user, password string) (*SCRAM, error) {
	c, err := newScramClient(password)
	if err != nil {
		return nil, err
	}
	c.firstBare = "n=" + strings.NewReplacer("=", "=3D", ",", "=2C").Replace(user) + ",r=" + c.nonce
	return &SCRAM{c: c}, nil
}

// First returns the client's first message.
func (s *SCRAM) First() []byte { return s.c.clientFirst() }

// Final answers the server's first message.
func (s *SCRAM) Final(serverFirst []byte) ([]byte, error) { return s.c.clientFinal(serverFirst) }

// Verify checks the server's final message, which proves it knows the password.
func (s *SCRAM) Verify(serverFinal []byte) error { return s.c.verify(serverFinal) }
