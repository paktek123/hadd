// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package samlstore keeps SAML auth methods and accounts. The controller reads them to
// serve logins and for the API.
//
// The repository does not authorise its caller and writes no audit events.
package samlstore

import (
	"context"
	"crypto/x509"
	stderrors "errors"
	"net/url"
	"strings"

	"github.com/paktek123/hadd/internal/auth/saml/metadata"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
)

const (
	methodPrefix  = "amsaml"
	accountPrefix = "acctsaml"
)

// The states of an auth method. A new method is inactive.
const (
	StateInactive      = "inactive"
	StateActivePrivate = "active-private"
	StateActivePublic  = "active-public"
)

var (
	// ErrNotFound is returned when there is no such object.
	ErrNotFound = stderrors.New("samlstore: not found")
	// ErrNotUnique is returned for a name already in use.
	ErrNotUnique = stderrors.New("samlstore: already in use")
)

// AuthMethod is a stored SAML auth method.
type AuthMethod struct {
	PublicId    string
	ScopeId     string
	Name        string // optional
	Description string // optional
	CreateTime  *timestamp.Timestamp
	UpdateTime  *timestamp.Timestamp
	// IsPrimaryAuthMethod is true if the method is its scope's primary one.
	IsPrimaryAuthMethod bool
	Issuer              string // the IdP entity id
	SSOURL              string
	APIURL              string
	Certificates        []*x509.Certificate
	// GroupsAttribute names the assertion attribute holding the user's groups.
	// Empty means groups are not read.
	GroupsAttribute string
	// Active is false unless the method may log users in.
	Active bool
	// State is one of StateInactive, StateActivePrivate and StateActivePublic.
	State   string
	Version uint32
}

// Repository stores SAML auth methods and accounts.
type Repository struct {
	reader db.Reader
	writer db.Writer
}

// NewRepository returns a Repository. All arguments are required.
func NewRepository(ctx context.Context, r db.Reader, w db.Writer) (*Repository, error) {
	const op = "samlstore.NewRepository"
	switch {
	case r == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing db reader")
	case w == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing db writer")
	}
	return &Repository{reader: r, writer: w}, nil
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

type createOptions struct{ groupsAttribute string }

// CreateOption is an option of CreateAuthMethod.
type CreateOption func(*createOptions)

// WithGroupsAttribute sets the assertion attribute holding the user's groups.
func WithGroupsAttribute(name string) CreateOption {
	return func(o *createOptions) { o.groupsAttribute = name }
}

// CreateAuthMethod stores a method for the identity provider an operator
// supplied the metadata of, with its signing certificates, and returns its id.
func (r *Repository) CreateAuthMethod(ctx context.Context, scopeId, name, description, apiURL string, idp metadata.IdP, opt ...CreateOption) (string, error) {
	const op = "samlstore.(Repository).CreateAuthMethod"
	switch {
	case scopeId == "":
		return "", errors.New(ctx, errors.InvalidParameter, op, "missing scope id")
	case strings.TrimSpace(idp.EntityId) == "" || !httpsURL(idp.SSOURL):
		return "", errors.New(ctx, errors.InvalidParameter, op, "an IdP entity id and https SSO URL are required")
	case len(idp.Certificates) == 0:
		return "", errors.New(ctx, errors.InvalidParameter, op, "an IdP signing certificate is required")
	case !httpsURL(apiURL):
		return "", errors.New(ctx, errors.InvalidParameter, op, "the api URL must be https")
	}
	var opts createOptions
	for _, o := range opt {
		o(&opts)
	}
	id, err := db.NewPublicId(ctx, methodPrefix)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	_, err = r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		if _, err := w.Exec(ctx, `insert into auth_saml_method (public_id, scope_id, name, description, idp_issuer, idp_sso_url, api_url, groups_attribute) values (?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{id, scopeId, nullable(name), nullable(description), idp.EntityId, idp.SSOURL, apiURL, nullable(opts.groupsAttribute)}); err != nil {
			return err
		}
		for _, c := range idp.Certificates {
			if c == nil || len(c.Raw) == 0 {
				return errors.New(ctx, errors.InvalidParameter, op, "empty certificate")
			}
			if _, err := w.Exec(ctx, `insert into auth_saml_certificate (auth_method_id, certificate) values (?, ?) on conflict do nothing`,
				[]any{id, c.Raw}); err != nil {
				return err
			}
		}
		return nil
	})
	switch {
	case errors.IsUniqueError(err):
		return "", ErrNotUnique
	case err != nil:
		return "", errors.Wrap(ctx, err, op)
	}
	return id, nil
}

// LookupAuthMethod returns a method with its certificates.
func (r *Repository) LookupAuthMethod(ctx context.Context, id string) (AuthMethod, error) {
	const op = "samlstore.(Repository).LookupAuthMethod"
	rows, err := r.reader.Query(ctx, `
select m.public_id, m.scope_id, coalesce(m.name, ''), coalesce(m.description, ''), m.create_time, m.update_time,
       exists(select 1 from iam_scope s where s.primary_auth_method_id = m.public_id),
       m.idp_issuer, m.idp_sso_url, m.api_url, m.state <> 'inactive', m.state, m.version, coalesce(m.groups_attribute, ''), c.certificate
  from auth_saml_method m
  join auth_saml_certificate c on c.auth_method_id = m.public_id
 where m.public_id = ?
 order by c.certificate`, []any{id})
	if err != nil {
		return AuthMethod{}, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var m AuthMethod
	for rows.Next() {
		var der []byte
		createTime, updateTime := new(timestamp.Timestamp), new(timestamp.Timestamp)
		if err := rows.Scan(&m.PublicId, &m.ScopeId, &m.Name, &m.Description, createTime, updateTime, &m.IsPrimaryAuthMethod, &m.Issuer, &m.SSOURL, &m.APIURL, &m.Active, &m.State, &m.Version, &m.GroupsAttribute, &der); err != nil {
			return AuthMethod{}, errors.Wrap(ctx, err, op)
		}
		m.CreateTime, m.UpdateTime = createTime, updateTime
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return AuthMethod{}, errors.New(ctx, errors.Decode, op, "a stored certificate cannot be parsed")
		}
		m.Certificates = append(m.Certificates, cert)
	}
	if err := rows.Err(); err != nil {
		return AuthMethod{}, errors.Wrap(ctx, err, op)
	}
	if m.PublicId == "" {
		return AuthMethod{}, ErrNotFound
	}
	return m, nil
}

// SetState activates or deactivates a method of the scope. version must be the
// method's current one; otherwise ErrNotFound is returned and nothing changes.
func (r *Repository) SetState(ctx context.Context, scopeId, id string, version uint32, state string) error {
	const op = "samlstore.(Repository).SetState"
	switch {
	case scopeId == "" || id == "" || version == 0:
		return errors.New(ctx, errors.InvalidParameter, op, "scope, id and version are required")
	case state != StateInactive && state != StateActivePrivate && state != StateActivePublic:
		return errors.New(ctx, errors.InvalidParameter, op, "unknown state")
	}
	n, err := r.writer.Exec(ctx, `update auth_saml_method set state = ? where public_id = ? and scope_id = ? and version = ?`,
		[]any{state, id, scopeId, version})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// DeleteAuthMethod deletes a method of the scope with its accounts.
func (r *Repository) DeleteAuthMethod(ctx context.Context, scopeId, id string) error {
	const op = "samlstore.(Repository).DeleteAuthMethod"
	n, err := r.writer.Exec(ctx, `delete from auth_saml_method where public_id = ? and scope_id = ?`, []any{id, scopeId})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// UpsertAccount returns the id of the account of the subject, creating it if
// needed and refreshing its email and name. An account is identified by auth
// method, issuer and subject only, never by email. The issuer must be the
// method's, and the values must come from a verified assertion.
// created reports whether this call added the account.
func (r *Repository) UpsertAccount(ctx context.Context, authMethodId, issuer, subject, email, fullName string) (accountId string, created bool, retErr error) {
	const op = "samlstore.(Repository).UpsertAccount"
	if authMethodId == "" || issuer == "" || subject == "" {
		return "", false, errors.New(ctx, errors.InvalidParameter, op, "auth method, issuer and subject are required")
	}
	m, err := r.LookupAuthMethod(ctx, authMethodId)
	if err != nil {
		return "", false, err
	}
	if m.Issuer != issuer {
		return "", false, errors.New(ctx, errors.InvalidParameter, op, "the issuer is not the one of the auth method")
	}
	id, err := db.NewPublicId(ctx, accountPrefix, db.WithPrngValues([]string{authMethodId, issuer, subject}))
	if err != nil {
		return "", false, errors.Wrap(ctx, err, op)
	}
	// The id is derived from the key, so it is the same for every login and an
	// update never changes it. The base account row is only inserted once.
	n, err := r.writer.Exec(ctx, `update auth_saml_account set email = ?, full_name = ? where auth_method_id = ? and issuer = ? and subject = ?`,
		[]any{nullable(email), nullable(fullName), authMethodId, issuer, subject})
	if err != nil {
		return "", false, errors.Wrap(ctx, err, op)
	}
	if n == 1 {
		return id, false, nil
	}
	_, err = r.writer.Exec(ctx, `insert into auth_saml_account (public_id, auth_method_id, issuer, subject, email, full_name) values (?, ?, ?, ?, ?, ?)`,
		[]any{id, authMethodId, issuer, subject, nullable(email), nullable(fullName)})
	switch {
	case errors.IsUniqueError(err):
		// A concurrent first login of the same subject created it.
		return id, false, nil
	case err != nil:
		return "", false, errors.Wrap(ctx, err, op)
	}
	return id, true, nil
}
