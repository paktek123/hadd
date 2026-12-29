// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package rdp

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
	// TargetPrefix is the prefix for public ids of a rdp.Target.
	TargetPrefix = "trdp"
)

// Vet validates that the given target.Target is a rdp.Target and that it
// has a Target store.
func (h targetHooks) Vet(ctx context.Context, t target.Target) error {
	const op = "rdp.vet"

	tt, ok := t.(*Target)
	if !ok {
		return errors.New(ctx, errors.InvalidParameter, op, "target is not a rdp.Target")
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

// VetForUpdate validates that the given target.Target is a rdp.Target,
// and that it has a Target store and that it isn't attempting to clear or
// set to zero the default port.
func (h targetHooks) VetForUpdate(ctx context.Context, t target.Target, paths []string) error {
	const op = "rdp.vetForUpdate"

	tt, ok := t.(*Target)
	if !ok {
		return errors.New(ctx, errors.InvalidParameter, op, "target is not a rdp.Target")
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

// VetCredentialSources allows brokered credentials of any kind, and one
// injected application credential: a user name and password, with or without
// a domain. The worker signs in to the RDP server with it.
func (h targetHooks) VetCredentialSources(ctx context.Context, libs []*target.CredentialLibrary, creds []*target.StaticCredential) error {
	const op = "rdp.VetCredentialSources"
	refuse := func(msg string) error {
		return errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	const unsupportedType = "rdp.Target can only inject a username_password or username_password_domain credential"
	const unsupportedPurpose = "rdp.Target does not support this credential purpose"
	injected := 0

	for _, c := range libs {
		switch c.GetCredentialPurpose() {
		case string(credential.BrokeredPurpose):
		case string(credential.InjectedApplicationPurpose):
			switch globals.CredentialType(c.CredentialType) {
			case globals.UsernamePasswordCredentialType, globals.UsernamePasswordDomainCredentialType:
				injected++
			default:
				return refuse(unsupportedType)
			}
		default:
			return refuse(unsupportedPurpose)
		}
	}
	for _, c := range creds {
		switch c.GetCredentialPurpose() {
		case string(credential.BrokeredPurpose):
		case string(credential.InjectedApplicationPurpose):
			if !injectableStaticCredential(c.GetCredentialId()) {
				return refuse(unsupportedType)
			}
			injected++
		default:
			return refuse(unsupportedPurpose)
		}
	}
	if injected > 1 {
		return refuse("rdp.Target supports one injected application credential source")
	}
	return nil
}

func injectableStaticCredential(id string) bool {
	for _, prefix := range []string{
		globals.UsernamePasswordCredentialPrefix,
		globals.UsernamePasswordCredentialPreviousPrefix,
		globals.UsernamePasswordDomainCredentialPrefix,
	} {
		if strings.HasPrefix(id, prefix+"_") {
			return true
		}
	}
	return false
}
