// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"time"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/target/ssh/hostkeypolicy"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// maxSessionInputFieldLength mirrors the worker decoder's bound on ids and
// the address. It duplicates the worker decoder's unexported bound
// (maxSessionInputIdLength in internal/daemon/worker/proxy/ssh); the
// round-trip test fails if the decoder starts refusing what is built here.
const maxSessionInputFieldLength = 256

// The bounds of an injected credential mirror the worker decoder's unexported
// bounds; the round-trip tests fail if the decoder starts refusing what is
// built here.
const (
	maxInjectedCredentialLength      = 16 * 1024
	maxInjectedCredentialFieldLength = 1024
	maxInjectedPrivateKeyLength      = 8 * 1024
	maxInjectedCertificateLength     = 4 * 1024
)

// InjectedCredentialArgs is the credential the worker presents upstream. It
// holds a username and exactly one of a password or a private key, which may
// have a passphrase and a signed certificate. BuildSessionInput zeroes these
// slices before it returns.
type InjectedCredentialArgs struct {
	Username   []byte
	Password   []byte
	PrivateKey []byte
	Passphrase []byte
	// Certificate is in authorized-key format and requires PrivateKey.
	Certificate []byte
}

func (c *InjectedCredentialArgs) zero() {
	if c == nil {
		return
	}
	clear(c.Username)
	clear(c.Password)
	clear(c.PrivateKey)
	clear(c.Passphrase)
	clear(c.Certificate)
}

// SessionInputArgs are the values from which the worker handler argument of an
// ssh session is built.
type SessionInputArgs struct {
	SessionId        string
	ConnectionId     string
	TargetId         string
	UpstreamAddress  string // host:port, resolved by the controller
	PinnedHostKeys   []string
	HostCAs          []string
	RecordingEnabled bool
	Expiration       time.Time

	// InjectedCredential is optional. When it is set, Encrypt is required and
	// must encrypt to the worker the session is assigned to.
	InjectedCredential *InjectedCredentialArgs
	Encrypt            func(ctx context.Context, plaintext []byte) ([]byte, error)
}

// BuildSessionInput builds the SshSessionInput worker handler argument and
// wraps it as the protocol context value. It fails closed: a missing id, a
// bad address, an expiration that is unset, an empty host key policy (no TOFU,
// no other source of trust) or an invalid policy all return an error and no
// message. An injected credential is only accepted together with a valid host
// key policy, travels only encrypted by a.Encrypt, and its plaintext is zeroed
// on every path. Error text is a fixed reason and never contains key material
// or credential values. It is not called by AuthorizeSession yet, so nothing
// is enabled by it.
func BuildSessionInput(ctx context.Context, a SessionInputArgs) (*anypb.Any, error) {
	const op = "ssh.BuildSessionInput"
	defer a.InjectedCredential.zero()
	fail := func(msg string) (*anypb.Any, error) {
		return nil, errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	for _, s := range []string{a.SessionId, a.ConnectionId, a.TargetId, a.UpstreamAddress} {
		if len(s) > maxSessionInputFieldLength {
			return fail("ssh session input field is too large")
		}
	}
	switch {
	case a.SessionId == "":
		return fail("ssh session input has no session id")
	case a.ConnectionId == "":
		return fail("ssh session input has no connection id")
	case a.TargetId == "":
		return fail("ssh session input has no target id")
	}
	host, port, err := net.SplitHostPort(a.UpstreamAddress)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
		return fail("ssh session input upstream address must be host:port")
	}
	if len(a.PinnedHostKeys)+len(a.HostCAs) == 0 {
		return fail("ssh target has no host key policy")
	}
	if len(a.PinnedHostKeys)+len(a.HostCAs) > hostkeypolicy.MaxHostKeys {
		return fail("ssh host key policy has too many entries")
	}
	if err := hostkeypolicy.ValidateHostKeys(a.PinnedHostKeys); err != nil {
		return fail("ssh host key policy is invalid")
	}
	for _, ca := range a.HostCAs {
		if err := hostkeypolicy.ValidateHostCA(ca); err != nil {
			return fail("ssh host key policy is invalid")
		}
	}
	if a.Expiration.IsZero() {
		return fail("ssh session input has no expiration")
	}
	in := &services.SshSessionInput{
		SessionId:        a.SessionId,
		ConnectionId:     a.ConnectionId,
		TargetId:         a.TargetId,
		UpstreamAddress:  a.UpstreamAddress,
		PinnedHostKeys:   append([]string(nil), a.PinnedHostKeys...),
		HostCas:          append([]string(nil), a.HostCAs...),
		RecordingEnabled: a.RecordingEnabled,
		Expiration:       timestamppb.New(a.Expiration),
	}
	if a.InjectedCredential != nil {
		enc, reason := sealInjectedCredential(ctx, a.InjectedCredential, a.Encrypt)
		if reason != "" {
			return fail(reason)
		}
		in.InjectedCredential = enc
	}
	msg, err := anypb.New(in)
	if err != nil {
		return fail("ssh session input could not be encoded")
	}
	return msg, nil
}

// sealInjectedCredential validates, marshals and encrypts c. It returns either
// the ciphertext or a fixed reason; an error from encrypt is dropped because
// its text is not known to be free of the plaintext.
func sealInjectedCredential(ctx context.Context, c *InjectedCredentialArgs, encrypt func(context.Context, []byte) ([]byte, error)) ([]byte, string) {
	switch {
	case len(c.Username) == 0:
		return nil, "ssh injected credential has no username"
	case len(c.Password) == 0 && len(c.PrivateKey) == 0:
		return nil, "ssh injected credential has no password or private key"
	case len(c.Password) > 0 && len(c.PrivateKey) > 0:
		return nil, "ssh injected credential must hold a password or a private key, not both"
	case len(c.Passphrase) > 0 && len(c.PrivateKey) == 0:
		return nil, "ssh injected credential has a passphrase without a private key"
	case len(c.Certificate) > 0 && len(c.PrivateKey) == 0:
		return nil, "ssh injected credential has a certificate without a private key"
	case len(c.Username) > maxInjectedCredentialFieldLength,
		len(c.Password) > maxInjectedCredentialFieldLength,
		len(c.Passphrase) > maxInjectedCredentialFieldLength,
		len(c.PrivateKey) > maxInjectedPrivateKeyLength,
		len(c.Certificate) > maxInjectedCertificateLength:
		return nil, "ssh injected credential field is too large"
	case encrypt == nil:
		return nil, "ssh injected credential cannot be encrypted"
	}
	// The string copies made for the protobuf message cannot be zeroed; they
	// are not retained past this function.
	plain, err := proto.Marshal(&services.SshInjectedCredential{
		Username:    string(c.Username),
		Password:    string(c.Password),
		PrivateKey:  c.PrivateKey,
		Passphrase:  c.Passphrase,
		Certificate: c.Certificate,
	})
	defer clear(plain)
	if err != nil {
		return nil, "ssh injected credential could not be encoded"
	}
	enc, err := encrypt(ctx, plain)
	switch {
	case err != nil, len(enc) == 0:
		return nil, "ssh injected credential could not be encrypted"
	case bytes.Equal(enc, plain):
		return nil, "ssh injected credential was not encrypted"
	case len(enc) > maxInjectedCredentialLength:
		return nil, "ssh injected credential is too large"
	}
	// enc may share memory with plain, which is zeroed on return.
	return bytes.Clone(enc), ""
}
