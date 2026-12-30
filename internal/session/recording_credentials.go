// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/internal/errors"
)

// RecordingCredentialKind says what a RecordingCredential names.
type RecordingCredentialKind string

// The kinds of credential a recording can name.
const (
	RecordingCredentialUsernamePassword    RecordingCredentialKind = "username_password"
	RecordingCredentialSshPrivateKey       RecordingCredentialKind = "ssh_private_key"
	RecordingCredentialJson                RecordingCredentialKind = "json"
	RecordingCredentialVaultLibrary        RecordingCredentialKind = "vault_library"
	RecordingCredentialVaultSshCertificate RecordingCredentialKind = "vault_ssh_certificate_library"
)

// RecordingCredential names a credential injected into a session. It holds no
// secret.
type RecordingCredential struct {
	Kind RecordingCredentialKind
	// PublicId is the id of the credential, or of the library that issues it.
	PublicId  string
	Username  string
	StoreId   string
	ProjectId string
}

const listRecordingCredentials = `
with
injected (id) as (
	select credential_static_id from session_credential_static
	 where session_id = @session_id and credential_purpose = 'injected_application'
	union
	select library_id from session_credential_dynamic
	 where session_id = @session_id and credential_purpose = 'injected_application'
),
named (kind, public_id, username, store_id) as (
	select 'username_password', public_id, username, store_id from credential_static_username_password_credential
	union all
	select 'username_password', public_id, username, store_id from credential_static_username_password_domain_credential
	union all
	select 'ssh_private_key', public_id, username, store_id from credential_static_ssh_private_key_credential
	union all
	select 'json', public_id, '', store_id from credential_static_json_credential
	union all
	select 'vault_library', public_id, '', store_id from credential_vault_generic_library
	union all
	select 'vault_library', public_id, '', store_id from credential_vault_ldap_library
	union all
	select 'vault_ssh_certificate_library', public_id, username, store_id from credential_vault_ssh_cert_library
)
select n.kind, n.public_id, n.username, n.store_id, coalesce(ss.project_id, vs.project_id)
  from injected i
  join named n on n.public_id = i.id
  left join credential_static_store ss on ss.public_id = n.store_id
  left join credential_vault_store vs on vs.public_id = n.store_id
 order by n.public_id`

// ListRecordingCredentials returns the injected credentials of a session, to be
// named in its recording. A credential of a kind that can not be named is left
// out.
func (r *Repository) ListRecordingCredentials(ctx context.Context, sessionId string) ([]RecordingCredential, error) {
	const op = "session.(Repository).ListRecordingCredentials"
	if sessionId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing session id")
	}
	rows, err := r.reader.Query(ctx, listRecordingCredentials, []any{sql.Named("session_id", sessionId)})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out []RecordingCredential
	for rows.Next() {
		var c RecordingCredential
		if err := rows.Scan(&c.Kind, &c.PublicId, &c.Username, &c.StoreId, &c.ProjectId); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return out, nil
}
