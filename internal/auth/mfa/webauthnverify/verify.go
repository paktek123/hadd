// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package webauthnverify checks the responses of a security key or passkey for
// a password account's second factor (docs/rfc/webauthn.md). It is the only
// package that imports the WebAuthn library.
//
// It is a library only: no API accepts the settings or a key yet.
//
// It is fail-closed, and its errors carry no challenge, response or key.
package webauthnverify

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	// ChallengeSize is the length of a challenge.
	ChallengeSize = 32
	// MaxOrigins is the most origins a relying party can list.
	MaxOrigins = 10
	// MaxResponseSize is the largest response that is read.
	MaxResponseSize = 64 << 10
)

var (
	// ErrSettings refuses a relying party id or origin.
	ErrSettings = errors.New("webauthn: invalid relying party id or origins")
	// ErrVerification refuses a response.
	ErrVerification = errors.New("webauthn: the security key response was refused")
	// ErrCounter refuses a signature counter that did not grow, which can
	// mean that the key was copied.
	ErrCounter = errors.New("webauthn: the signature counter did not increase")
)

// RelyingParty is the validated relying party of an auth method.
type RelyingParty struct {
	id      string
	origins []string
}

// Credential is a registered key.
type Credential struct {
	// ID is the credential id the authenticator chose.
	ID []byte
	// PublicKey is the COSE encoded public key. It is not secret.
	PublicKey []byte
	SignCount uint32
	// Transports are the hints of the browser, such as "usb".
	Transports []string
}

// New validates a relying party id and its origins. The id is a lowercase DNS
// name. Each origin is https, or http on localhost, and its host is the id or
// a subdomain of it.
func New(id string, origins []string) (*RelyingParty, error) {
	if !validDnsName(id) || len(origins) == 0 || len(origins) > MaxOrigins {
		return nil, ErrSettings
	}
	for _, o := range origins {
		u, err := url.Parse(o)
		// The origin must be exactly what a browser reports: nothing but the
		// scheme, the host and a port that is not the default.
		if err != nil || u.Host == "" || o != u.Scheme+"://"+u.Host {
			return nil, ErrSettings
		}
		host := u.Hostname()
		switch {
		case !validDnsName(host):
		case u.Scheme != "https" && !(u.Scheme == "http" && host == "localhost"):
		case host != id && !strings.HasSuffix(host, "."+id):
		case u.Scheme == "https" && u.Port() == "443":
		case u.Scheme == "http" && u.Port() == "80":
		case strings.HasSuffix(u.Host, ":"):
		default:
			continue
		}
		return nil, ErrSettings
	}
	return &RelyingParty{id: id, origins: slices.Clone(origins)}, nil
}

func validDnsName(s string) bool {
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.IndexFunc(l, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
			}) >= 0 {
			return false
		}
	}
	// A name whose last label is a number is read as an address by browsers.
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// algorithms are the signature algorithms a new key may use: ES256, EdDSA and
// RS256.
var algorithms = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

// checkClient checks what the browser says it signed.
func (rp *RelyingParty) checkClient(c protocol.CollectedClientData, ceremony protocol.CeremonyType, challenge []byte) bool {
	want := base64.RawURLEncoding.EncodeToString(challenge)
	return len(challenge) == ChallengeSize &&
		c.Type == ceremony &&
		subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(want)) == 1 &&
		slices.Contains(rp.origins, c.Origin) &&
		!c.CrossOrigin && c.TopOrigin == ""
}

// checkAuthenticator checks what the key signed: the relying party, that the
// user was present and that the user was verified.
func (rp *RelyingParty) checkAuthenticator(a protocol.AuthenticatorData) bool {
	want := sha256.Sum256([]byte(rp.id))
	return subtle.ConstantTimeCompare(a.RPIDHash, want[:]) == 1 &&
		a.Flags.UserPresent() && a.Flags.UserVerified()
}

// Register checks the JSON of the PublicKeyCredential that
// navigator.credentials.create returned for challenge.
func (rp *RelyingParty) Register(challenge, response []byte) (*Credential, error) {
	if rp == nil || len(response) == 0 || len(response) > MaxResponseSize {
		return nil, ErrVerification
	}
	p, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, ErrVerification
	}
	auth := p.Response.AttestationObject.AuthData
	if !rp.checkClient(p.Response.CollectedClientData, protocol.CreateCeremony, challenge) ||
		!rp.checkAuthenticator(auth) ||
		len(auth.AttData.CredentialID) == 0 || len(auth.AttData.CredentialPublicKey) == 0 {
		return nil, ErrVerification
	}
	if _, err := p.Verify(base64.RawURLEncoding.EncodeToString(challenge), rp.id, rp.origins, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, nil, algorithms,
		protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return nil, ErrVerification
	}
	c := &Credential{
		ID:        slices.Clone(auth.AttData.CredentialID),
		PublicKey: slices.Clone(auth.AttData.CredentialPublicKey),
		SignCount: auth.Counter,
	}
	for _, t := range p.Response.Transports {
		c.Transports = append(c.Transports, string(t))
	}
	return c, nil
}

// Assert checks the JSON of the PublicKeyCredential that
// navigator.credentials.get returned for challenge against the registered
// credential of the account, and returns the new signature counter. The caller
// must store it with a compare-and-set.
func (rp *RelyingParty) Assert(challenge, response []byte, c Credential) (uint32, error) {
	if rp == nil || len(response) == 0 || len(response) > MaxResponseSize || len(c.ID) == 0 || len(c.PublicKey) == 0 {
		return 0, ErrVerification
	}
	p, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return 0, ErrVerification
	}
	auth := p.Response.AuthenticatorData
	if subtle.ConstantTimeCompare(p.RawID, c.ID) != 1 ||
		!rp.checkClient(p.Response.CollectedClientData, protocol.AssertCeremony, challenge) ||
		!rp.checkAuthenticator(auth) {
		return 0, ErrVerification
	}
	if err := p.Verify(base64.RawURLEncoding.EncodeToString(challenge), rp.id, "", rp.origins, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, c.PublicKey,
		protocol.SignaturePolicy{}); err != nil {
		return 0, ErrVerification
	}
	// Only after the signature is good, so that an unsigned message cannot
	// claim that a key was copied.
	if (auth.Counter != 0 || c.SignCount != 0) && auth.Counter <= c.SignCount {
		return 0, ErrCounter
	}
	return auth.Counter, nil
}
