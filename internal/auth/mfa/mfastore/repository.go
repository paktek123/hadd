// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package mfastore keeps the TOTP factor of password accounts in the database,
// so that every controller sees the same attempt count, last used step,
// recovery codes and used challenges. The secret is encrypted with the scope's
// database key. The authenticate flow does not call it yet, so an enrolled
// factor is not asked for at login.
//
// The repository checks codes, not authority: the caller decides who may enrol,
// reset or ask, and writes the audit events.
package mfastore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	stderrors "errors"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/auth/mfa/attempts"
	"github.com/paktek123/hadd/internal/auth/mfa/recovery"
	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"google.golang.org/protobuf/proto"
)

// ErrInvalidCode is returned for every refused code: wrong, replayed, locked
// out, or for an account without a factor. They are deliberately not told
// apart.
var ErrInvalidCode = stderrors.New("mfastore: invalid code")

// ErrAlreadyEnrolled is returned when a confirmed factor exists.
var ErrAlreadyEnrolled = stderrors.New("mfastore: a factor is already enrolled")

// Repository stores TOTP factors.
type Repository struct {
	reader db.Reader
	writer db.Writer
	kms    *kms.Kms
	clock  func() time.Time
}

// NewRepository returns a Repository. All arguments are required.
func NewRepository(ctx context.Context, r db.Reader, w db.Writer, k *kms.Kms) (*Repository, error) {
	const op = "mfastore.NewRepository"
	switch {
	case r == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing db reader")
	case w == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing db writer")
	case k == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing kms")
	}
	return &Repository{reader: r, writer: w, kms: k, clock: time.Now}, nil
}

type factor struct {
	scopeId   string
	ctSecret  []byte
	confirmed bool
	lastStep  uint64
	state     attempts.State
}

// lockFactor reads the factor of accountId and locks its row until the
// transaction ends, so that concurrent attempts are checked one at a time. It
// returns nil when there is none. The inner join to the account state cannot
// hide a factor: triggers create and remove that row with the factor.
func lockFactor(ctx context.Context, w db.Writer, accountId string) (*factor, error) {
	const op = "mfastore.lockFactor"
	rows, err := w.Query(ctx, `
select a.scope_id, t.ct_secret, t.confirmed_time, t.last_step, s.failures, s.window_start, s.locked_until
  from auth_password_mfa_totp t
  join auth_password_account a on a.public_id = t.account_id
  join auth_password_mfa_account s on s.account_id = t.account_id
 where t.account_id = ?
   for update of t, s`, []any{accountId})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		return nil, nil
	}
	var f factor
	var confirmed, window, locked sql.NullTime
	var step int64
	if err := rows.Scan(&f.scopeId, &f.ctSecret, &confirmed, &step, &f.state.Failures, &window, &locked); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	f.confirmed, f.lastStep = confirmed.Valid, uint64(step)
	f.state.WindowStart, f.state.LockedUntil = window.Time, locked.Time
	return &f, nil
}

func saveState(ctx context.Context, w db.Writer, accountId string, s attempts.State) error {
	nullable := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t
	}
	_, err := w.Exec(ctx, `update auth_password_mfa_account set failures = ?, window_start = ?, locked_until = ? where account_id = ?`,
		[]any{s.Failures, nullable(s.WindowStart), nullable(s.LockedUntil), accountId})
	return err
}

// StartEnrolment stores a new unconfirmed secret for the account, replacing an
// earlier unconfirmed one, and returns it to be shown to the owner once. The
// caller must have re-authenticated the owner.
func (r *Repository) StartEnrolment(ctx context.Context, accountId string) ([]byte, error) {
	const op = "mfastore.(Repository).StartEnrolment"
	if accountId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing account id")
	}
	scopeId, err := r.accountScope(ctx, accountId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return nil, errors.New(ctx, errors.GenKey, op, "could not generate a secret")
	}
	wrapper, err := r.kms.GetWrapper(ctx, scopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	ct, keyId, err := seal(ctx, wrapper, accountId, secret)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	// The where clause keeps a confirmed factor from being overwritten.
	n, err := r.writer.Exec(ctx, `
insert into auth_password_mfa_totp as t (account_id, ct_secret, key_id)
values (?, ?, ?)
    on conflict (account_id) do update
   set ct_secret = excluded.ct_secret, key_id = excluded.key_id, last_step = 0
 where t.confirmed_time is null`, []any{accountId, ct, keyId})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if n != 1 {
		return nil, ErrAlreadyEnrolled
	}
	return secret, nil
}

func (r *Repository) accountScope(ctx context.Context, accountId string) (string, error) {
	const op = "mfastore.(Repository).accountScope"
	rows, err := r.reader.Query(ctx, `select scope_id from auth_password_account where public_id = ?`, []any{accountId})
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var scopeId string
	if rows.Next() {
		if err := rows.Scan(&scopeId); err != nil {
			return "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	if scopeId == "" {
		return "", errors.New(ctx, errors.RecordNotFound, op, "password account not found")
	}
	return scopeId, nil
}

// Enrolled reports whether the account has a confirmed factor. A caller must
// treat an error as "cannot log in", not as "not enrolled".
func (r *Repository) Enrolled(ctx context.Context, accountId string) (bool, error) {
	const op = "mfastore.(Repository).Enrolled"
	if accountId == "" {
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing account id")
	}
	rows, err := r.reader.Query(ctx, `select 1 from auth_password_mfa_totp where account_id = ? and confirmed_time is not null`, []any{accountId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	found := rows.Next()
	if err := rows.Err(); err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return found, nil
}

// attempt runs one code check against the locked factor. check returns false
// for a wrong code; the failure is then counted and committed. A locked out
// account is not checked at all.
func (r *Repository) attempt(ctx context.Context, accountId string, wantConfirmed bool, check func(db.Writer, *factor, time.Time) (bool, error)) error {
	const op = "mfastore.(Repository).attempt"
	if accountId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "missing account id")
	}
	var accepted bool
	_, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		accepted = false
		f, err := lockFactor(ctx, w, accountId)
		if err != nil {
			return err
		}
		now := r.clock()
		if f == nil || f.confirmed != wantConfirmed || !f.state.Allowed(now) {
			return nil
		}
		ok, err := check(w, f, now)
		if err != nil {
			return err
		}
		next := f.state.Failed(now)
		if ok {
			next = f.state.Succeeded(now)
		}
		if err := saveState(ctx, w, accountId, next); err != nil {
			return err
		}
		accepted = ok
		return nil
	})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if !accepted {
		return ErrInvalidCode
	}
	return nil
}

// checkTOTP verifies code against the factor and records the used step.
func (r *Repository) checkTOTP(ctx context.Context, w db.Writer, f *factor, accountId, code string, now time.Time) (bool, error) {
	wrapper, err := r.kms.GetWrapper(ctx, f.scopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return false, err
	}
	secret, err := open(ctx, wrapper, accountId, f.ctSecret)
	if err != nil {
		return false, err
	}
	defer clear(secret)
	step, err := totp.Verify(secret, code, now, f.lastStep)
	if stderrors.Is(err, totp.ErrInvalidCode) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = w.Exec(ctx, `update auth_password_mfa_totp set last_step = ? where account_id = ?`, []any{int64(step), accountId})
	return err == nil, err
}

// Confirm activates an unconfirmed factor with a first valid code and returns
// the recovery codes, to be shown once.
func (r *Repository) Confirm(ctx context.Context, accountId, code string) ([]string, error) {
	const op = "mfastore.(Repository).Confirm"
	codes, hashes, err := recovery.New()
	if err != nil {
		return nil, errors.New(ctx, errors.GenKey, op, "could not generate recovery codes")
	}
	err = r.attempt(ctx, accountId, false, func(w db.Writer, f *factor, now time.Time) (bool, error) {
		ok, err := r.checkTOTP(ctx, w, f, accountId, code, now)
		if err != nil || !ok {
			return false, err
		}
		if _, err := w.Exec(ctx, `update auth_password_mfa_totp set confirmed_time = ? where account_id = ?`, []any{now, accountId}); err != nil {
			return false, err
		}
		for _, h := range hashes {
			if _, err := w.Exec(ctx, `insert into auth_password_mfa_recovery_code (account_id, code_hash) values (?, ?)`, []any{accountId, h}); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// VerifyCode accepts a TOTP code once for an account with a confirmed factor.
func (r *Repository) VerifyCode(ctx context.Context, accountId, code string) error {
	return r.attempt(ctx, accountId, true, func(w db.Writer, f *factor, now time.Time) (bool, error) {
		return r.checkTOTP(ctx, w, f, accountId, code, now)
	})
}

// UseRecoveryCode accepts a recovery code and removes it.
func (r *Repository) UseRecoveryCode(ctx context.Context, accountId, code string) error {
	return r.attempt(ctx, accountId, true, func(w db.Writer, _ *factor, _ time.Time) (bool, error) {
		rows, err := w.Query(ctx, `select code_hash from auth_password_mfa_recovery_code where account_id = ?`, []any{accountId})
		if err != nil {
			return false, err
		}
		defer rows.Close()
		var hashes [][]byte
		for rows.Next() {
			var h []byte
			if err := rows.Scan(&h); err != nil {
				return false, err
			}
			hashes = append(hashes, h)
		}
		if err := rows.Err(); err != nil {
			return false, err
		}
		i, err := recovery.Match(code, hashes)
		if err != nil {
			return false, nil
		}
		n, err := w.Exec(ctx, `delete from auth_password_mfa_recovery_code where account_id = ? and code_hash = ?`, []any{accountId, hashes[i]})
		return n == 1, err
	})
}

// UseChallenge records that the login challenge token was exchanged. A second
// use returns ErrInvalidCode. The token itself must be verified first; only its
// digest is stored.
func (r *Repository) UseChallenge(ctx context.Context, accountId, token string, expiration time.Time) error {
	const op = "mfastore.(Repository).UseChallenge"
	now := r.clock()
	if accountId == "" || token == "" || !expiration.After(now) {
		return ErrInvalidCode
	}
	if _, err := r.writer.Exec(ctx, `delete from auth_password_mfa_used_challenge where account_id = ? and expiration_time < ?`, []any{accountId, now}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	h := sha256.Sum256([]byte(token))
	n, err := r.writer.Exec(ctx, `
insert into auth_password_mfa_used_challenge (challenge_hash, account_id, expiration_time)
select ?, account_id, ? from auth_password_mfa_totp where account_id = ? and confirmed_time is not null
    on conflict (challenge_hash) do nothing`, []any{h[:], expiration, accountId})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if n != 1 {
		return ErrInvalidCode
	}
	return nil
}

// Remove deletes the factor with its recovery codes and reports whether there
// was one. The caller must have checked a current code or recovery code, or
// that an administrator holds the grant to reset, and must audit it.
func (r *Repository) Remove(ctx context.Context, accountId string) (bool, error) {
	const op = "mfastore.(Repository).Remove"
	if accountId == "" {
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing account id")
	}
	n, err := r.writer.Exec(ctx, `delete from auth_password_mfa_totp where account_id = ?`, []any{accountId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return n == 1, nil
}

// seal encrypts secret bound to the account, so a ciphertext copied to another
// account does not decrypt.
func seal(ctx context.Context, w wrapping.Wrapper, accountId string, secret []byte) ([]byte, string, error) {
	const op = "mfastore.seal"
	blob, err := w.Encrypt(ctx, secret, wrapping.WithAad([]byte(accountId)))
	if err != nil {
		return nil, "", errors.New(ctx, errors.Encrypt, op, "could not encrypt the secret")
	}
	keyId, err := w.KeyId(ctx)
	if err != nil {
		return nil, "", errors.New(ctx, errors.Encrypt, op, "could not read the key id")
	}
	ct, err := proto.Marshal(blob)
	if err != nil {
		return nil, "", errors.New(ctx, errors.Encode, op, "could not encode the secret")
	}
	return ct, keyId, nil
}

func open(ctx context.Context, w wrapping.Wrapper, accountId string, ct []byte) ([]byte, error) {
	const op = "mfastore.open"
	blob := &wrapping.BlobInfo{}
	if err := proto.Unmarshal(ct, blob); err != nil {
		return nil, errors.New(ctx, errors.Decode, op, "could not decode the secret")
	}
	secret, err := w.Decrypt(ctx, blob, wrapping.WithAad([]byte(accountId)))
	if err != nil {
		return nil, errors.New(ctx, errors.Decrypt, op, "could not decrypt the secret")
	}
	return secret, nil
}

// RecordTokenVerification records that the auth token was issued after its
// account's second factor was verified, which targets that need a recent
// second factor read.
func (r *Repository) RecordTokenVerification(ctx context.Context, authTokenId string) error {
	const op = "mfastore.(Repository).RecordTokenVerification"
	if authTokenId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "missing auth token id")
	}
	if _, err := r.writer.Exec(ctx, `insert into auth_token_second_factor (token_id) values (?)`, []any{authTokenId}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
