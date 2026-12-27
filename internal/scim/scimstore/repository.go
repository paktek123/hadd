// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimstore keeps SCIM provisioning sources, their bearer tokens and
// the users and groups each source manages. No SCIM endpoint calls it yet.
//
// The repository does not authorise its caller: who may create a source, or
// create and revoke tokens, is decided by the caller, which also writes the
// audit events.
package scimstore

import (
	"context"
	"crypto/sha256"
	stderrors "errors"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/scim/scimtoken"
)

// MaxTokenLifetime is the longest a token may be valid.
const MaxTokenLifetime = 365 * 24 * time.Hour

const (
	sourcePrefix = "scims"
	tokenPrefix  = "scimt"
)

var (
	// ErrNotFound is returned for an object the source does not manage. It is
	// the same whether the object exists or not.
	ErrNotFound = stderrors.New("scimstore: not found")
	// ErrNotUnique is returned for a name or external id already in use.
	ErrNotUnique = stderrors.New("scimstore: already in use")
)

// Repository stores SCIM sources.
type Repository struct {
	reader db.Reader
	writer db.Writer
	clock  func() time.Time
}

// NewRepository returns a Repository. All arguments are required.
func NewRepository(ctx context.Context, r db.Reader, w db.Writer) (*Repository, error) {
	const op = "scimstore.NewRepository"
	switch {
	case r == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing db reader")
	case w == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing db writer")
	}
	return &Repository{reader: r, writer: w, clock: time.Now}, nil
}

func (r *Repository) exec(ctx context.Context, op errors.Op, query string, args ...any) (int, error) {
	n, err := r.writer.Exec(ctx, query, args)
	switch {
	case err == nil:
		return n, nil
	case errors.IsUniqueError(err):
		return 0, ErrNotUnique
	}
	return 0, errors.Wrap(ctx, err, op)
}

// CreateSource creates a source for an OIDC or LDAP auth method of the scope
// and returns its id.
func (r *Repository) CreateSource(ctx context.Context, scopeId, authMethodId, name string) (string, error) {
	const op = "scimstore.(Repository).CreateSource"
	if scopeId == "" || authMethodId == "" || strings.TrimSpace(name) == "" {
		return "", errors.New(ctx, errors.InvalidParameter, op, "scope, auth method and name are required")
	}
	id, err := db.NewPublicId(ctx, sourcePrefix)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	if _, err := r.exec(ctx, op, `insert into scim_source (public_id, scope_id, auth_method_id, name) values (?, ?, ?, ?)`,
		id, scopeId, authMethodId, name); err != nil {
		return "", err
	}
	return id, nil
}

// CreateToken adds a token to the source. The token is returned once; only its
// digest is stored.
func (r *Repository) CreateToken(ctx context.Context, sourceId string, lifetime time.Duration) (tokenId, token string, err error) {
	const op = "scimstore.(Repository).CreateToken"
	if sourceId == "" || lifetime <= 0 || lifetime > MaxTokenLifetime {
		return "", "", errors.New(ctx, errors.InvalidParameter, op, "a source id and a lifetime of at most 365 days are required")
	}
	tokenId, err = db.NewPublicId(ctx, tokenPrefix)
	if err != nil {
		return "", "", errors.Wrap(ctx, err, op)
	}
	token, hash, err := scimtoken.New()
	if err != nil {
		return "", "", errors.New(ctx, errors.GenKey, op, "could not generate a token")
	}
	if _, err := r.exec(ctx, op, `insert into scim_token (public_id, source_id, token_hash, expiration_time) values (?, ?, ?, ?)`,
		tokenId, sourceId, hash, r.clock().Add(lifetime)); err != nil {
		return "", "", err
	}
	return tokenId, token, nil
}

// RevokeToken revokes a token of the source at once.
func (r *Repository) RevokeToken(ctx context.Context, sourceId, tokenId string) error {
	const op = "scimstore.(Repository).RevokeToken"
	n, err := r.exec(ctx, op, `update scim_token set revoked_time = ? where public_id = ? and source_id = ? and revoked_time is null`,
		r.clock(), tokenId, sourceId)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// Authenticate checks an Authorization header against the unexpired,
// unrevoked tokens of the source and returns the id of the matching token.
// An unknown source and a bad token both return scimtoken.ErrUnauthorized.
func (r *Repository) Authenticate(ctx context.Context, sourceId, header string) (string, error) {
	const op = "scimstore.(Repository).Authenticate"
	_, token, _ := strings.Cut(header, " ")
	hash := sha256.Sum256([]byte(token))
	rows, err := r.reader.Query(ctx, `
select public_id, token_hash from scim_token
 where source_id = ? and token_hash = ? and revoked_time is null and expiration_time > ?`,
		[]any{sourceId, hash[:], r.clock()})
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var id string
	var stored []byte
	if rows.Next() {
		if err := rows.Scan(&id, &stored); err != nil {
			return "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	// This also checks the scheme and the form of the token, and refuses
	// everything when no row matched.
	if err := scimtoken.CheckHeader(header, stored); err != nil {
		return "", err
	}
	return id, nil
}

// UserLink ties a user and its account to the source that manages them.
type UserLink struct {
	UserId     string
	AccountId  string
	UserName   string
	ExternalId string // optional
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// LinkUser records that the source manages the user. The account must belong
// to the user and to the source's auth method. Linking an account that existed
// before provisioning is an administrator's decision: the caller must not do
// it because a name or email address matches.
func (r *Repository) LinkUser(ctx context.Context, sourceId string, l UserLink) error {
	const op = "scimstore.(Repository).LinkUser"
	if sourceId == "" || l.UserId == "" || l.AccountId == "" || strings.TrimSpace(l.UserName) == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "source, user, account and user name are required")
	}
	_, err := r.exec(ctx, op, `insert into scim_user_link (user_id, source_id, account_id, user_name, external_id) values (?, ?, ?, ?, ?)`,
		l.UserId, sourceId, l.AccountId, l.UserName, nullable(l.ExternalId))
	return err
}

// LookupUser returns the link of a user the source manages.
func (r *Repository) LookupUser(ctx context.Context, sourceId, userId string) (UserLink, error) {
	const op = "scimstore.(Repository).LookupUser"
	rows, err := r.reader.Query(ctx, `
select user_id, account_id, user_name, coalesce(external_id, '') from scim_user_link
 where source_id = ? and user_id = ?`, []any{sourceId, userId})
	if err != nil {
		return UserLink{}, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return UserLink{}, errors.Wrap(ctx, err, op)
		}
		return UserLink{}, ErrNotFound
	}
	var l UserLink
	if err := rows.Scan(&l.UserId, &l.AccountId, &l.UserName, &l.ExternalId); err != nil {
		return UserLink{}, errors.Wrap(ctx, err, op)
	}
	return l, nil
}

// LinkGroup records that the source manages the group, which must be in the
// source's scope.
func (r *Repository) LinkGroup(ctx context.Context, sourceId, groupId, externalId string) error {
	const op = "scimstore.(Repository).LinkGroup"
	if sourceId == "" || groupId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "source and group are required")
	}
	_, err := r.exec(ctx, op, `insert into scim_group_link (group_id, source_id, external_id) values (?, ?, ?)`,
		groupId, sourceId, nullable(externalId))
	return err
}

// ManagesGroup returns ErrNotFound unless the source manages the group.
func (r *Repository) ManagesGroup(ctx context.Context, sourceId, groupId string) error {
	const op = "scimstore.(Repository).ManagesGroup"
	rows, err := r.reader.Query(ctx, `select 1 from scim_group_link where source_id = ? and group_id = ?`, []any{sourceId, groupId})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	found := rows.Next()
	if err := rows.Err(); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if !found {
		return ErrNotFound
	}
	return nil
}
