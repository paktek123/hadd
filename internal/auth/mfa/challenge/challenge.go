// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package challenge issues the short lived token that ties a second factor
// answer to a password that was already verified. The token is authenticated,
// not encrypted: it carries only ids.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	// Lifetime is how long a token is accepted.
	Lifetime     = 5 * time.Minute
	minKeyLength = 32
	maxTokenLen  = 1024
	domain       = "hadd-mfa-challenge-v1\x00"
)

// ErrInvalid is returned for any token that must not be accepted.
var ErrInvalid = errors.New("challenge: invalid or expired token")

// Claims identify the half finished login.
type Claims struct {
	AuthMethodId string `json:"am"`
	AccountId    string `json:"acct"`
	ExpiresAt    int64  `json:"exp"`
	// Nonce makes every token different, so that using one up does not use up
	// another issued for the same account in the same second.
	Nonce []byte `json:"n"`
}

// Issue returns a token for the account, valid for Lifetime from now.
func Issue(key []byte, authMethodId, accountId string, now time.Time) (string, error) {
	if len(key) < minKeyLength {
		return "", errors.New("challenge: key is too short")
	}
	if authMethodId == "" || accountId == "" {
		return "", errors.New("challenge: auth method id and account id are required")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("challenge: could not generate a nonce")
	}
	body, err := json.Marshal(Claims{AuthMethodId: authMethodId, AccountId: accountId, ExpiresAt: now.Add(Lifetime).Unix(), Nonce: nonce})
	if err != nil {
		return "", errors.New("challenge: could not encode claims")
	}
	p := base64.RawURLEncoding.EncodeToString(body)
	tok := p + "." + base64.RawURLEncoding.EncodeToString(mac(key, p))
	if len(tok) > maxTokenLen {
		return "", errors.New("challenge: ids are too long")
	}
	return tok, nil
}

// Verify returns the claims of an unexpired token issued with key for
// authMethodId. The token can be presented again until it expires, so the
// second factor itself must be single use.
func Verify(key []byte, token, authMethodId string, now time.Time) (Claims, error) {
	// The base64 decoder skips CR and LF, even in strict mode, so they would
	// give a second spelling of a token that callers tell apart by digest.
	if strings.ContainsAny(token, "\r\n") {
		return Claims{}, ErrInvalid
	}
	if len(key) < minKeyLength || len(token) > maxTokenLen || authMethodId == "" {
		return Claims{}, ErrInvalid
	}
	p, sig, ok := strings.Cut(token, ".")
	if !ok {
		return Claims{}, ErrInvalid
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac(key, p)) {
		return Claims{}, ErrInvalid
	}
	body, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return Claims{}, ErrInvalid
	}
	var c Claims
	if err := json.Unmarshal(body, &c); err != nil {
		return Claims{}, ErrInvalid
	}
	if c.AuthMethodId != authMethodId || c.AccountId == "" || now.Unix() >= c.ExpiresAt {
		return Claims{}, ErrInvalid
	}
	return c, nil
}

func mac(key []byte, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain))
	m.Write([]byte(payload))
	return m.Sum(nil)
}
