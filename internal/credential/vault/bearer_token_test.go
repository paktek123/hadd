// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package vault

import (
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBaseToBearerToken(t *testing.T) {
	kv2 := map[string]any{"data": map[string]any{"token": "t-kv2"}, "metadata": map[string]any{}}
	for name, tc := range map[string]struct {
		attribute string
		data      map[string]any
		want      string
	}{
		"default attribute":  {data: map[string]any{"token": "t-1"}, want: "t-1"},
		"kv version 2":       {data: kv2, want: "t-kv2"},
		"override":           {attribute: "service_account_token", data: map[string]any{"service_account_token": "t-2", "token": "other"}, want: "t-2"},
		"json pointer":       {attribute: "/auth/client_token", data: map[string]any{"auth": map[string]any{"client_token": "t-3"}}, want: "t-3"},
		"missing":            {data: map[string]any{"password": "p"}},
		"override missing":   {attribute: "secret_id", data: map[string]any{"token": "t"}},
		"empty":              {data: map[string]any{"token": ""}},
		"not a string":       {data: map[string]any{"token": 12}},
		"no data in secret":  {},
		"nested, not a text": {data: map[string]any{"token": map[string]any{"value": "t"}}},
	} {
		t.Run(name, func(t *testing.T) {
			lib := &genericIssuingCredentialLibrary{
				CredType:       string(globals.BearerTokenCredentialType),
				TokenAttribute: tc.attribute,
			}
			got, err := convert(t.Context(), &baseCred{lib: lib, secretData: tc.data})
			if tc.want == "" {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "t-")
				return
			}
			require.NoError(t, err)
			token, ok := got.(credential.BearerToken)
			require.True(t, ok)
			assert.Equal(t, credential.Password(tc.want), token.Token())
		})
	}
}

// The override must survive the database and reach the library that issues
// credentials. None of this needs a Vault server.
func TestRepository_BearerTokenLibrary(t *testing.T) {
	ctx := t.Context()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	repo, err := NewRepository(ctx, rw, rw, kmsCache, scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)
	_, prj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	store := TestCredentialStores(t, conn, wrapper, prj.GetPublicId(), 1)[0]

	in, err := NewCredentialLibrary(store.GetPublicId(), "/secret/data/app",
		WithCredentialType(globals.BearerTokenCredentialType),
		WithMappingOverride(NewBearerTokenOverride(WithOverrideTokenAttribute("secret_id"))))
	require.NoError(t, err)
	created, err := repo.CreateCredentialLibrary(ctx, prj.GetPublicId(), in)
	require.NoError(t, err)

	attribute := func(want string) {
		t.Helper()
		got, err := repo.LookupCredentialLibrary(ctx, created.GetPublicId())
		require.NoError(t, err)
		assert.Equal(t, string(globals.BearerTokenCredentialType), got.GetCredentialType())
		if want == "" {
			assert.Nil(t, got.MappingOverride)
		} else {
			require.IsType(t, &BearerTokenOverride{}, got.MappingOverride)
			assert.Equal(t, want, got.MappingOverride.(*BearerTokenOverride).TokenAttribute)
		}
		libs, err := repo.getIssueCredLibraries(ctx, []credential.Request{{SourceId: created.GetPublicId()}})
		require.NoError(t, err)
		require.Len(t, libs, 1)
		require.IsType(t, &genericIssuingCredentialLibrary{}, libs[0])
		assert.Equal(t, want, libs[0].(*genericIssuingCredentialLibrary).TokenAttribute)
	}
	attribute("secret_id")

	update := created.clone()
	update.MappingOverride = NewBearerTokenOverride(WithOverrideTokenAttribute("client_token"))
	updated, _, err := repo.UpdateCredentialLibrary(ctx, prj.GetPublicId(), update, update.GetVersion(), []string{MappingOverrideField})
	require.NoError(t, err)
	attribute("client_token")

	update = updated.clone()
	update.MappingOverride = nil
	_, _, err = repo.UpdateCredentialLibrary(ctx, prj.GetPublicId(), update, update.GetVersion(), []string{MappingOverrideField})
	require.NoError(t, err)
	attribute("")

	// An override of another type is refused.
	in, err = NewCredentialLibrary(store.GetPublicId(), "/secret/data/other",
		WithCredentialType(globals.BearerTokenCredentialType),
		WithMappingOverride(NewPasswordOverride(WithOverridePasswordAttribute("p"))))
	require.NoError(t, err)
	_, err = repo.CreateCredentialLibrary(ctx, prj.GetPublicId(), in)
	assert.Error(t, err)
}
