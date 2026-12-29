// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/saml/metadata"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, db.TestWrapper(t)))
	r, err := NewRepository(ctx, rw, rw)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	idp := metadata.IdP{EntityId: "https://idp.example.com", SSOURL: "https://idp.example.com/sso", Certificates: []*x509.Certificate{cert}}
	const api = "https://hadd.example.com"

	for name, bad := range map[string]func() (string, error){
		"no scope": func() (string, error) { return r.CreateAuthMethod(ctx, "", "a", "", api, idp) },
		"http api": func() (string, error) { return r.CreateAuthMethod(ctx, org.PublicId, "a", "", "http://x", idp) },
		"no certs": func() (string, error) {
			return r.CreateAuthMethod(ctx, org.PublicId, "a", "", api, metadata.IdP{EntityId: "i", SSOURL: api})
		},
		"no entity id": func() (string, error) {
			return r.CreateAuthMethod(ctx, org.PublicId, "a", "", api, metadata.IdP{SSOURL: api, Certificates: idp.Certificates})
		},
	} {
		_, err := bad()
		assert.Error(t, err, name)
	}

	id, err := r.CreateAuthMethod(ctx, org.PublicId, "corp", "", api, idp)
	require.NoError(t, err)
	_, err = r.CreateAuthMethod(ctx, org.PublicId, "corp", "", api, idp)
	assert.ErrorIs(t, err, ErrNotUnique)
	m, err := r.LookupAuthMethod(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, idp.EntityId, m.Issuer)
	require.Len(t, m.Certificates, 1)
	assert.Equal(t, der, m.Certificates[0].Raw)

	first, firstCreated, err := r.UpsertAccount(ctx, id, idp.EntityId, "name-id-1", "a@example.com", "A")
	require.NoError(t, err)
	again, againCreated, err := r.UpsertAccount(ctx, id, idp.EntityId, "name-id-1", "new@example.com", "")
	require.NoError(t, err)
	assert.Equal(t, first, again)
	assert.True(t, firstCreated)
	assert.False(t, againCreated)
	other, otherCreated, err := r.UpsertAccount(ctx, id, idp.EntityId, "name-id-2", "new@example.com", "")
	require.NoError(t, err)
	assert.NotEqual(t, first, other, "accounts are not matched by email")
	assert.True(t, otherCreated)
	_, _, err = r.UpsertAccount(ctx, id, "https://evil.example.com", "name-id-1", "", "")
	assert.Error(t, err)
	_, _, err = r.UpsertAccount(ctx, "amsaml_nobody", idp.EntityId, "x", "", "")
	assert.ErrorIs(t, err, ErrNotFound)

	assert.False(t, m.Active)
	assert.Equal(t, StateInactive, m.State)
	assert.ErrorIs(t, r.SetState(ctx, "global", id, m.Version, StateActivePublic), ErrNotFound, "another scope")
	assert.ErrorIs(t, r.SetState(ctx, org.PublicId, id, m.Version+1, StateActivePublic), ErrNotFound, "another version")
	assert.Error(t, r.SetState(ctx, org.PublicId, id, m.Version, "active"))
	assert.Error(t, r.SetState(ctx, org.PublicId, id, 0, StateActivePublic))
	require.NoError(t, r.SetState(ctx, org.PublicId, id, m.Version, StateActivePublic))
	active, err := r.LookupAuthMethod(ctx, id)
	require.NoError(t, err)
	assert.True(t, active.Active)
	assert.Equal(t, StateActivePublic, active.State)
	assert.Equal(t, m.Version+1, active.Version)

	assert.ErrorIs(t, r.DeleteAuthMethod(ctx, "global", id), ErrNotFound)
	require.NoError(t, r.DeleteAuthMethod(ctx, org.PublicId, id))
	_, err = r.LookupAuthMethod(ctx, id)
	assert.ErrorIs(t, err, ErrNotFound)
}
