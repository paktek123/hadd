// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package paramstore keeps the parameter values of a runbook run between its
// request and its start, encrypted with the project's database key
// (docs/rfc/runbooks.md). The database deletes the values when the approval is
// denied or used; a controller job (RegisterJob) deletes those of lapsed
// approvals.
//
// It is a library: only package runrequest, which no API uses, stores or reads
// values. It authorizes
// nobody and writes no audit event: a caller of Get must check that the reader
// may see the values and record that they were shown. Errors are those of this
// package and never carry a value or a database error.
package paramstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"unicode"
	"unicode/utf8"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/v2/extras/structwrapping"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/util"
)

// MaxBytes bounds the encoded parameters of one run.
const MaxBytes = 64 << 10

// Errors returned by Repository.
var (
	ErrStore    = errors.New("paramstore: the parameter store failed")
	ErrInvalid  = errors.New("paramstore: invalid parameters")
	ErrNotFound = errors.New("paramstore: no parameters for this approval")
)

const (
	insertQuery = `
insert into runbook_run_parameter (approval_id, project_id, ct_parameters, key_id)
values (@approval, @project, @ct, @key)`

	selectQuery = `
select p.project_id, p.ct_parameters, p.key_id
  from runbook_run_parameter p
  join runbook_approval a on a.public_id = p.approval_id
 where p.approval_id = @approval
   and a.state in ('pending', 'approved')
   and a.expire_time > now()`

	deleteExpiredQuery = `
delete from runbook_run_parameter p
 using runbook_approval a
 where a.public_id = p.approval_id and a.expire_time <= now()`
)

// sealed is what is encrypted. The approval id is inside the ciphertext so that
// the values of one row are not accepted in another.
type sealed struct {
	ApprovalID string            `json:"approval_id"`
	Parameters map[string]string `json:"parameters"`
}

type envelope struct {
	CtParameters []byte `wrapping:"ct,parameters"`
	Parameters   []byte `wrapping:"pt,parameters"`
}

// Repository stores run parameters.
type Repository struct {
	reader db.Reader
	writer db.Writer
	kms    kms.GetWrapperer
}

// New returns a Repository. All arguments are required.
func New(r db.Reader, w db.Writer, k kms.GetWrapperer) (*Repository, error) {
	if util.IsNil(r) || util.IsNil(w) || util.IsNil(k) {
		return nil, ErrStore
	}
	return &Repository{reader: r, writer: w, kms: k}, nil
}

// Put stores the parameters of the pending approval approvalID, once. Names and
// values must be text without control, bidirectional or other format
// characters or variation selectors (tab and line feed are allowed in values),
// so that what an approver is shown is what runs. There are at most
// runbook.MaxParameters of them.
func (r *Repository) Put(ctx context.Context, approvalID, projectID string, params map[string]string) error {
	if approvalID == "" || projectID == "" || len(params) > runbook.MaxParameters {
		return ErrInvalid
	}
	for name, value := range params {
		if name == "" || !showable(name, false) || !showable(value, true) {
			return ErrInvalid
		}
	}
	plain, err := json.Marshal(sealed{ApprovalID: approvalID, Parameters: params})
	if err != nil || len(plain) > MaxBytes {
		return ErrInvalid
	}
	defer clear(plain)
	wrapper, keyID, err := r.wrapper(ctx, projectID)
	if err != nil {
		return err
	}
	env := &envelope{Parameters: plain}
	if err := structwrapping.WrapStruct(ctx, wrapper, env); err != nil {
		return ErrStore
	}
	n, err := r.writer.Exec(ctx, insertQuery, []any{
		sql.Named("approval", approvalID), sql.Named("project", projectID),
		sql.Named("ct", env.CtParameters), sql.Named("key", keyID),
	})
	if err != nil || n != 1 {
		return ErrStore
	}
	return nil
}

// Get returns the parameters of an approval that is waiting or approved and has
// not lapsed, and the project they belong to.
func (r *Repository) Get(ctx context.Context, approvalID string) (map[string]string, string, error) {
	if approvalID == "" {
		return nil, "", ErrInvalid
	}
	rows, err := r.reader.Query(ctx, selectQuery, []any{sql.Named("approval", approvalID)})
	if err != nil {
		return nil, "", ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return nil, "", ErrStore
		}
		return nil, "", ErrNotFound
	}
	var projectID, keyID string
	var ct []byte
	if err := rows.Scan(&projectID, &ct, &keyID); err != nil {
		return nil, "", ErrStore
	}
	wrapper, err := r.kms.GetWrapper(ctx, projectID, kms.KeyPurposeDatabase, kms.WithKeyId(keyID))
	if err != nil {
		return nil, "", ErrStore
	}
	s, err := open(ctx, wrapper, approvalID, ct)
	if err != nil {
		return nil, "", err
	}
	return s.Parameters, projectID, nil
}

// DeleteExpired deletes the parameters of lapsed approvals and returns how many
// rows it deleted.
func (r *Repository) DeleteExpired(ctx context.Context) (int, error) {
	n, err := r.writer.Exec(ctx, deleteExpiredQuery, nil)
	if err != nil {
		return 0, ErrStore
	}
	return n, nil
}

// wrapper returns the current database key of the project and its version id.
func (r *Repository) wrapper(ctx context.Context, projectID string) (wrapping.Wrapper, string, error) {
	wrapper, err := r.kms.GetWrapper(ctx, projectID, kms.KeyPurposeDatabase)
	if err != nil {
		return nil, "", ErrStore
	}
	keyID, err := wrapper.KeyId(ctx)
	if err != nil || keyID == "" {
		return nil, "", ErrStore
	}
	return wrapper, keyID, nil
}

// open decrypts ct and checks that it was stored for approvalID.
func open(ctx context.Context, wrapper wrapping.Wrapper, approvalID string, ct []byte) (sealed, error) {
	env := &envelope{CtParameters: ct}
	if err := structwrapping.UnwrapStruct(ctx, wrapper, env); err != nil {
		return sealed{}, ErrStore
	}
	defer clear(env.Parameters)
	var s sealed
	if err := json.Unmarshal(env.Parameters, &s); err != nil || s.ApprovalID != approvalID {
		return sealed{}, ErrStore
	}
	return s, nil
}

// showable reports whether s reads on screen as what it is.
func showable(s string, lines bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if lines && (c == '\t' || c == '\n') {
			continue
		}
		if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return false
		}
	}
	return true
}
