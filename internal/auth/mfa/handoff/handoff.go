// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package handoff is the parts of the CLI's hand-off of a security key sign-in
// to a browser on the same machine (docs/rfc/webauthn.md, "CLI"): the
// verifier the CLI keeps, the code shown in both places, and the loopback
// listener that receives the single use code.
//
// It is a library only: neither the controller nor the CLI uses it yet.
package handoff

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"
)

// secretSize is the number of random bytes of a verifier and of a code.
const secretSize = 32

// MinPort is the lowest loopback port the controller may redirect to.
const MinPort = 1024

var errSecret = errors.New("handoff: unable to make a random secret")

// NewSecret returns a new verifier or code.
func NewSecret() (string, error) {
	b := make([]byte, secretSize)
	if _, err := rand.Read(b); err != nil {
		return "", errSecret
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validSecret(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == secretSize
}

// Hash is what the controller stores of a verifier or a code.
func Hash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// Matches reports, in constant time, whether secret is well formed and has the
// stored hash.
func Matches(secret string, hash []byte) bool {
	return validSecret(secret) && subtle.ConstantTimeCompare(Hash(secret), hash) == 1
}

// comparisonAlphabet has no characters that look like one another.
const comparisonAlphabet = "BCDFGHJKLMNPQRSTVWXZ23456789"

// ComparisonCode is the short code shown in the terminal and in the page, so
// that the user can see that the page belongs to their own sign in. Both
// sides derive it from the hash of the verifier. It is not a secret and it
// authenticates nothing by itself.
func ComparisonCode(verifierHash []byte) (string, error) {
	if len(verifierHash) != sha256.Size {
		return "", errors.New("handoff: invalid verifier hash")
	}
	h := sha256.Sum256(append([]byte("hadd webauthn comparison code\x00"), verifierHash...))
	out := make([]byte, 0, 9)
	for i, b := range h[:8] {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, comparisonAlphabet[int(b)%len(comparisonAlphabet)])
	}
	return string(out), nil
}

// Listener receives the redirect of the browser on 127.0.0.1.
type Listener struct {
	l    net.Listener
	host string
	port int
}

// Listen opens a random loopback port.
func Listen() (*Listener, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("handoff: unable to listen on the loopback address")
	}
	port := l.Addr().(*net.TCPAddr).Port
	if port < MinPort {
		_ = l.Close()
		return nil, errors.New("handoff: the system gave a privileged port")
	}
	return &Listener{l: l, port: port, host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, nil
}

// Port is the port to register with the controller.
func (l *Listener) Port() int { return l.port }

// Close closes the listener.
func (l *Listener) Close() error { return l.l.Close() }

const done = "<!doctype html><meta charset=utf-8><title>hadd</title><p>Return to your terminal. You can close this page.</p>"

// Wait returns the code of the first well formed redirect, and closes the
// listener. It ends with an error when ctx ends. Other requests are refused
// and do not end the wait. A code is only of use to the holder of the
// verifier, so a wrong one sent by another local process is refused by the
// controller.
func (l *Listener) Wait(ctx context.Context) (string, error) {
	codes := make(chan string, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    8 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			code := r.URL.Query().Get("code")
			// The Host check stops a web page from reaching the listener
			// through a name that it points at the loopback address.
			if r.Method != http.MethodGet || r.Host != l.host || r.URL.Path != "/callback" || !validSecret(code) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(done))
			select {
			case codes <- code:
			default:
			}
		}),
	}
	srv.SetKeepAlivesEnabled(false)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l.l) }()
	defer func() {
		// Let the page be sent before the connections are closed.
		stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(stop) != nil {
			_ = srv.Close()
		}
	}()
	select {
	case code := <-codes:
		return code, nil
	case <-ctx.Done():
		return "", ctx.Err()
	case <-served:
		return "", errors.New("handoff: the loopback listener stopped")
	}
}
