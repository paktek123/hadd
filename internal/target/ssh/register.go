// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"context"
	"math"
	"strings"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/target"
)

type targetHooks struct{}

func init() {
	target.Register(Subtype, targetHooks{}, TargetPrefix)
}

const (
	// TargetPrefix is the prefix for public ids of a ssh.Target.
	TargetPrefix = "tssh"
)

// Vet validates that the given target.Target is a ssh.Target and that it
// has a Target store.
func (h targetHooks) Vet(ctx context.Context, t target.Target) error {
	const op = "ssh.vet"

	tt, ok := t.(*Target)
	if !ok {
		return errors.New(ctx, errors.InvalidParameter, op, "target is not a ssh.Target")
	}

	if tt == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "missing target")
	}

	if tt.Target == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "missing target store")
	}
	if tt.GetDefaultPort() == 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "missing target default port")
	}
	if tt.GetDefaultPort() > math.MaxUint16 {
		return errors.New(ctx, errors.InvalidParameter, op, "invalid default port number")
	}
	if tt.GetDefaultClientPort() > math.MaxUint16 {
		return errors.New(ctx, errors.InvalidParameter, op, "invalid default client port number")
	}
	return nil
}

// VetForUpdate validates that the given target.Target is a ssh.Target,
// and that it has a Target store and that it isn't attempting to clear or
// set to zero the default port.
func (h targetHooks) VetForUpdate(ctx context.Context, t target.Target, paths []string) error {
	const op = "ssh.vetForUpdate"

	tt, ok := t.(*Target)
	if !ok {
		return errors.New(ctx, errors.InvalidParameter, op, "target is not a ssh.Target")
	}

	switch {
	case tt == nil:
		return errors.New(ctx, errors.InvalidParameter, op, "missing target")
	case tt.Target == nil:
		return errors.New(ctx, errors.InvalidParameter, op, "missing target store")
	}

	for _, f := range paths {
		if strings.EqualFold("defaultport", f) {
			if tt.GetDefaultPort() == 0 {
				return errors.New(ctx, errors.InvalidParameter, op, "clearing or setting default port to zero")
			}
			if tt.GetDefaultPort() > math.MaxUint16 {
				return errors.New(ctx, errors.InvalidParameter, op, "invalid default port number")
			}
		}
		if strings.EqualFold("defaultclientport", f) {
			if tt.GetDefaultClientPort() > math.MaxUint16 {
				return errors.New(ctx, errors.InvalidParameter, op, "invalid default client port number")
			}
		}
	}

	return nil
}

// VetCredentialSources accepts brokered credential sources, and at most one
// injected application credential source of a kind the worker can inject: a
// username with a password, an ssh private key, or an ssh certificate. Any
// other purpose or kind is an error. The host key policy an injected source
// needs is checked by the caller and again when a session is authorized.
func (h targetHooks) VetCredentialSources(ctx context.Context, libs []*target.CredentialLibrary, creds []*target.StaticCredential) error {
	const op = "ssh.VetCredentialSources"
	injected := 0

	for _, c := range libs {
		switch c.GetCredentialPurpose() {
		case string(credential.BrokeredPurpose):
		case string(credential.InjectedApplicationPurpose):
			if !injectableLibraryType(c.CredentialType) {
				return errors.New(ctx, errors.InvalidParameter, op, "ssh.Target cannot inject this credential library type")
			}
			injected++
		default:
			return errors.New(ctx, errors.InvalidParameter, op, "ssh.Target does not support this credential purpose")
		}
	}
	for _, c := range creds {
		switch c.GetCredentialPurpose() {
		case string(credential.BrokeredPurpose):
		case string(credential.InjectedApplicationPurpose):
			if !injectableStaticCredential(c.GetCredentialId()) {
				return errors.New(ctx, errors.InvalidParameter, op, "ssh.Target cannot inject this credential type")
			}
			injected++
		default:
			return errors.New(ctx, errors.InvalidParameter, op, "ssh.Target does not support this credential purpose")
		}
	}
	if injected > 1 {
		return errors.New(ctx, errors.InvalidParameter, op, "ssh.Target supports one injected application credential source")
	}
	return nil
}

func injectableLibraryType(t string) bool {
	switch globals.CredentialType(t) {
	case globals.UsernamePasswordCredentialType, globals.SshPrivateKeyCredentialType, globals.SshCertificateCredentialType:
		return true
	}
	return false
}

func injectableStaticCredential(id string) bool {
	for _, prefix := range []string{
		globals.UsernamePasswordCredentialPrefix,
		globals.UsernamePasswordCredentialPreviousPrefix,
		globals.SshPrivateKeyCredentialPrefix,
	} {
		if strings.HasPrefix(id, prefix+"_") {
			return true
		}
	}
	return false
}
