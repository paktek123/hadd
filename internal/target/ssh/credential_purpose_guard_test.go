// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/store"
	"github.com/stretchr/testify/assert"
)

// Brokered sources are unrestricted; an injected source must be one the worker
// can inject, and there is at most one.
func TestVetCredentialSources(t *testing.T) {
	ctx := context.Background()
	h := targetHooks{}
	lib := func(p credential.Purpose, typ globals.CredentialType) *target.CredentialLibrary {
		return &target.CredentialLibrary{CredentialLibrary: &store.CredentialLibrary{CredentialPurpose: string(p)}, CredentialType: string(typ)}
	}
	cred := func(p credential.Purpose, id string) *target.StaticCredential {
		return &target.StaticCredential{StaticCredential: &store.StaticCredential{CredentialPurpose: string(p), CredentialId: id}}
	}
	libs := func(l ...*target.CredentialLibrary) []*target.CredentialLibrary { return l }
	creds := func(c ...*target.StaticCredential) []*target.StaticCredential { return c }
	injected := credential.InjectedApplicationPurpose

	for _, id := range []string{"credup_1", "cred_1", "credspk_1"} {
		assert.NoError(t, h.VetCredentialSources(ctx, nil, creds(cred(injected, id))), id)
	}
	for _, typ := range []globals.CredentialType{globals.UsernamePasswordCredentialType, globals.SshPrivateKeyCredentialType, globals.SshCertificateCredentialType} {
		assert.NoError(t, h.VetCredentialSources(ctx, libs(lib(injected, typ)), nil), typ)
	}
	assert.NoError(t, h.VetCredentialSources(ctx,
		libs(lib(credential.BrokeredPurpose, "unspecified"), lib(injected, globals.SshCertificateCredentialType)),
		creds(cred(credential.BrokeredPurpose, "credjson_1"))))

	for _, id := range []string{"credupd_1", "credp_1", "credjson_1", "credup", ""} {
		assert.Error(t, h.VetCredentialSources(ctx, nil, creds(cred(injected, id))), id)
	}
	for _, typ := range []globals.CredentialType{"unspecified", "username_password_domain", ""} {
		assert.Error(t, h.VetCredentialSources(ctx, libs(lib(injected, typ)), nil), typ)
	}
	for _, p := range []credential.Purpose{"injected", ""} {
		assert.Error(t, h.VetCredentialSources(ctx, libs(lib(p, globals.UsernamePasswordCredentialType)), nil), p)
		assert.Error(t, h.VetCredentialSources(ctx, nil, creds(cred(p, "credup_1"))), p)
	}
	assert.Error(t, h.VetCredentialSources(ctx, libs(lib(injected, globals.SshCertificateCredentialType)), creds(cred(injected, "credup_1"))))
	assert.Error(t, h.VetCredentialSources(ctx, nil, creds(cred(injected, "credup_1"), cred(injected, "credspk_1"))))
}
