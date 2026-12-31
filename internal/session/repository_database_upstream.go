// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// DatabaseUpstream is the TLS trust of the database server of a postgres or
// mysql or mssql session, as it was when the session was authorized.
type DatabaseUpstream struct {
	CaCertificate string
	TlsServerName string
}

// fetchDatabaseUpstream returns the trust stored with a session. A session of
// another target type has none, and the result is the zero value.
func fetchDatabaseUpstream(ctx context.Context, read db.Reader, sessionId string) (DatabaseUpstream, error) {
	const op = "session.fetchDatabaseUpstream"
	rows, err := read.Query(ctx, `
select ca_certificate, tls_server_name
  from session_database_upstream
 where session_id = ?`, []any{sessionId})
	if err != nil {
		return DatabaseUpstream{}, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out DatabaseUpstream
	if rows.Next() {
		var ca, name sql.NullString
		if err := rows.Scan(&ca, &name); err != nil {
			return DatabaseUpstream{}, errors.Wrap(ctx, err, op)
		}
		out.CaCertificate, out.TlsServerName = ca.String, name.String
	}
	if err := rows.Err(); err != nil {
		return DatabaseUpstream{}, errors.Wrap(ctx, err, op)
	}
	return out, nil
}
