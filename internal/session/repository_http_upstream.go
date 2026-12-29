// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// HttpUpstream is how the application of an http session is reached, as it was
// when the session was authorized.
type HttpUpstream struct {
	Scheme            string
	CaCertificate     string
	TlsServerName     string
	InjectsCredential bool
}

// fetchHttpUpstream returns the upstream settings stored with a session. A
// session of a target that is not an http target has none, and the result is
// the zero value.
func fetchHttpUpstream(ctx context.Context, read db.Reader, sessionId string) (HttpUpstream, error) {
	const op = "session.fetchHttpUpstream"
	rows, err := read.Query(ctx, `
select upstream_scheme, ca_certificate, tls_server_name, injects_credential
  from session_http_upstream
 where session_id = ?`, []any{sessionId})
	if err != nil {
		return HttpUpstream{}, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out HttpUpstream
	if rows.Next() {
		var ca, name sql.NullString
		if err := rows.Scan(&out.Scheme, &ca, &name, &out.InjectsCredential); err != nil {
			return HttpUpstream{}, errors.Wrap(ctx, err, op)
		}
		out.CaCertificate, out.TlsServerName = ca.String, name.String
	}
	if err := rows.Err(); err != nil {
		return HttpUpstream{}, errors.Wrap(ctx, err, op)
	}
	return out, nil
}
