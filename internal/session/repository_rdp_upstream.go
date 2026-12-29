// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// RdpUpstream is how the RDP server of an rdp session is reached, as it was when
// the session was authorized.
type RdpUpstream struct {
	CaCertificate     string
	TlsServerName     string
	InjectsCredential bool
}

// fetchRdpUpstream returns the settings stored with a session. A session of
// another target type has none, and the result is the zero value.
func fetchRdpUpstream(ctx context.Context, read db.Reader, sessionId string) (RdpUpstream, error) {
	const op = "session.fetchRdpUpstream"
	rows, err := read.Query(ctx, `
select ca_certificate, tls_server_name, injects_credential
  from session_rdp_upstream
 where session_id = ?`, []any{sessionId})
	if err != nil {
		return RdpUpstream{}, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out RdpUpstream
	if rows.Next() {
		var ca, name sql.NullString
		if err := rows.Scan(&ca, &name, &out.InjectsCredential); err != nil {
			return RdpUpstream{}, errors.Wrap(ctx, err, op)
		}
		out.CaCertificate, out.TlsServerName = ca.String, name.String
	}
	if err := rows.Err(); err != nil {
		return RdpUpstream{}, errors.Wrap(ctx, err, op)
	}
	return out, nil
}
