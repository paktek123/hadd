// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package target

import (
	"context"
	"database/sql"
	"time"

	"github.com/paktek123/hadd/internal/auth/mfa/stepup"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// MfaMaxAgeField is the field mask path of UpdateTarget that sets or removes
// the second factor requirement of a target.
const MfaMaxAgeField = "MfaMaxAgeSeconds"

// MfaMaxAges returns, for each of the targets that needs a recent second
// factor, how many seconds old the factor's verification may be.
func (r *Repository) MfaMaxAges(ctx context.Context, targetIds ...string) (map[string]uint32, error) {
	const op = "target.(Repository).MfaMaxAges"
	ages := map[string]uint32{}
	if len(targetIds) == 0 {
		return ages, nil
	}
	rows, err := r.reader.Query(ctx, `select target_id, max_age_seconds from target_mfa_requirement where target_id in (?)`, []any{targetIds})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var age uint32
		if err := rows.Scan(&id, &age); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		ages[id] = age
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return ages, nil
}

// CheckStepUp returns nil when the target needs no second factor, or when the
// auth token was issued with one recently enough. Otherwise it returns
// stepup.ErrRequired. A verification counts only while the factor it was made
// with is still enrolled. The times compared are both the database's.
func (r *Repository) CheckStepUp(ctx context.Context, targetId, authTokenId string) error {
	const op = "target.(Repository).CheckStepUp"
	if targetId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "missing target id")
	}
	const query = `
select r.max_age_seconds,
       (select v.create_time
          from auth_token_second_factor v
          join auth_token t on t.public_id = v.token_id
          join auth_password_mfa_totp f on f.account_id = t.auth_account_id
         where v.token_id = ?
           and f.confirmed_time <= v.create_time),
       now()
  from target_mfa_requirement r
 where r.target_id = ?`
	rows, err := r.reader.Query(ctx, query, []any{authTokenId, targetId})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	if rows.Next() {
		var age int64
		var verified sql.NullTime
		var now time.Time
		if err := rows.Scan(&age, &verified, &now); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		return stepup.Check(verified.Time, time.Duration(age)*time.Second, now)
	}
	if err := rows.Err(); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

// storeMfaRequirement sets the requirement of a target, or removes it when
// maxAgeSeconds is zero.
func storeMfaRequirement(ctx context.Context, w db.Writer, targetId string, maxAgeSeconds uint32) error {
	const op = "target.storeMfaRequirement"
	statement, args := `delete from target_mfa_requirement where target_id = ?`, []any{targetId}
	if maxAgeSeconds > 0 {
		if time.Duration(maxAgeSeconds)*time.Second > stepup.MaxAge {
			return errors.New(ctx, errors.InvalidParameter, op, "the maximum age of a second factor is too large")
		}
		statement = `insert into target_mfa_requirement (target_id, max_age_seconds) values (?, ?)
on conflict (target_id) do update set max_age_seconds = excluded.max_age_seconds`
		args = append(args, maxAgeSeconds)
	}
	if _, err := w.Exec(ctx, statement, args); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
