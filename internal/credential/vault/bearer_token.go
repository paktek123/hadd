// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package vault

import (
	"context"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/credential/vault/internal/password"
	"github.com/paktek123/hadd/internal/credential/vault/store"
	"github.com/paktek123/hadd/internal/db/sanitize"
	"github.com/paktek123/hadd/internal/db/sentinel"
	"github.com/paktek123/hadd/internal/errors"
	"google.golang.org/protobuf/proto"
)

// defaultTokenAttribute is the attribute of a Vault secret that holds the
// bearer token when the library does not override it.
const defaultTokenAttribute = "token"

// A BearerTokenOverride contains optional values for overriding the default
// mapping used to map a Vault secret to a bearer token credential type for the
// credential library that owns it.
type BearerTokenOverride struct {
	*store.BearerTokenOverride
	tableName string `gorm:"-"`
}

var _ MappingOverride = (*BearerTokenOverride)(nil)

// NewBearerTokenOverride creates a new in memory BearerTokenOverride.
// WithOverrideTokenAttribute is the only valid option. All other options are
// ignored.
func NewBearerTokenOverride(opt ...Option) *BearerTokenOverride {
	opts := getOpts(opt...)
	return &BearerTokenOverride{
		BearerTokenOverride: &store.BearerTokenOverride{
			TokenAttribute: sanitize.String(opts.withOverrideTokenAttribute),
		},
	}
}

func allocBearerTokenOverride() *BearerTokenOverride {
	return &BearerTokenOverride{
		BearerTokenOverride: &store.BearerTokenOverride{},
	}
}

func (o *BearerTokenOverride) clone() MappingOverride {
	cp := proto.Clone(o.BearerTokenOverride)
	return &BearerTokenOverride{
		BearerTokenOverride: cp.(*store.BearerTokenOverride),
	}
}

func (o *BearerTokenOverride) setLibraryId(i string) {
	o.LibraryId = i
}

func (o *BearerTokenOverride) sanitize() {
	if sentinel.Is(o.TokenAttribute) {
		o.TokenAttribute = ""
	}
}

// TableName returns the table name.
func (o *BearerTokenOverride) TableName() string {
	if o.tableName != "" {
		return o.tableName
	}
	return "credential_vault_generic_library_bearer_token_mapping_override"
}

// SetTableName sets the table name.
func (o *BearerTokenOverride) SetTableName(n string) {
	o.tableName = n
}

var _ credential.BearerToken = (*bearerTokenCred)(nil)

type bearerTokenCred struct {
	*baseCred
	token credential.Password
}

func (c *bearerTokenCred) Token() credential.Password { return c.token }

func baseToBearerToken(ctx context.Context, bc *baseCred) (*bearerTokenCred, error) {
	switch {
	case bc == nil:
		return nil, errors.E(ctx, errors.WithCode(errors.InvalidParameter), errors.WithMsg("nil baseCred"))
	case bc.lib == nil:
		return nil, errors.E(ctx, errors.WithCode(errors.InvalidParameter), errors.WithMsg("nil baseCred.lib"))
	case bc.Library().CredentialType() != globals.BearerTokenCredentialType:
		return nil, errors.E(ctx, errors.WithCode(errors.InvalidParameter), errors.WithMsg("invalid credential type"))
	}

	lib, ok := bc.lib.(*genericIssuingCredentialLibrary)
	if !ok {
		return nil, errors.E(ctx, errors.WithCode(errors.InvalidParameter), errors.WithMsg("baseCred.lib is not of type genericIssuingCredentialLibrary"))
	}

	attr := lib.TokenAttribute
	if attr == "" {
		attr = defaultTokenAttribute
	}
	// Extract reads a string attribute or a JSON pointer, including in a KV
	// version 2 secret. It serves any single string, not only passwords.
	token := password.Extract(bc.secretData, attr)
	if token == "" {
		return nil, errors.E(ctx, errors.WithCode(errors.VaultInvalidCredentialMapping))
	}

	return &bearerTokenCred{
		baseCred: bc,
		token:    credential.Password(token),
	}, nil
}
