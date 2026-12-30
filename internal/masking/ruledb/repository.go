// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package ruledb reads stored masking rules from the database. The controller
// reads them when it builds the rule sets of a session. Nothing writes them
// yet.
//
// Errors come from internal/errors and wrap ErrStore. None wraps a database
// error, which can echo a pattern or a replacement.
package ruledb

import (
	"context"
	"database/sql"
	"encoding/json"
	stderrors "errors"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/masking"
)

// ErrStore means the database could not be read.
var ErrStore = stderrors.New("ruledb: the masking rule store failed")

func storeError(ctx context.Context, code errors.Code, op errors.Op) error {
	return errors.New(ctx, code, op, ErrStore.Error(), errors.WithWrap(ErrStore))
}

const listQuery = `
select public_id, scope_id, name, description, detector, regex, replacement, all_targets,
cast(array_to_json(target_ids) as text), cast(array_to_json(selector_scope_ids) as text),
cast(array_to_json(role_ids) as text), cast(array_to_json(principal_ids) as text),
enabled
  from masking_rule
 where scope_id in (select jsonb_array_elements_text(cast(@scopes as jsonb)))
 order by public_id`

// Repository reads stored masking rules.
type Repository struct {
	reader db.Reader
}

// New returns a Repository. The reader is required.
func New(ctx context.Context, r db.Reader) (*Repository, error) {
	const op = "ruledb.New"
	if r == nil {
		return nil, storeError(ctx, errors.InvalidParameter, op)
	}
	return &Repository{reader: r}, nil
}

// ListForProject returns every rule, enabled or not, that may apply to a target
// of the project, and the scopes that own them: the project, its organization
// and global. A rule of any other scope is never returned.
func (r *Repository) ListForProject(ctx context.Context, projectID string) ([]masking.Rule, []string, error) {
	const op = "ruledb.(Repository).ListForProject"
	if projectID == "" {
		return nil, nil, storeError(ctx, errors.InvalidParameter, op)
	}
	orgID, err := r.organization(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	scopes := []string{projectID, orgID, "global"}
	rules, err := r.list(ctx, scopes)
	if err != nil {
		return nil, nil, err
	}
	return rules, scopes, nil
}

func (r *Repository) organization(ctx context.Context, projectID string) (string, error) {
	const op = "ruledb.(Repository).organization"
	rows, err := r.reader.Query(ctx,
		`select parent_id from iam_scope where public_id = @id and type = 'project'`,
		[]any{sql.Named("id", projectID)})
	if err != nil {
		return "", storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var orgID string
	for rows.Next() {
		if err := rows.Scan(&orgID); err != nil {
			return "", storeError(ctx, errors.Io, op)
		}
	}
	if rows.Err() != nil || orgID == "" {
		return "", storeError(ctx, errors.Io, op)
	}
	return orgID, nil
}

// list returns all the rows or an error, never part of a result.
func (r *Repository) list(ctx context.Context, scopeIDs []string) ([]masking.Rule, error) {
	const op = "ruledb.(Repository).list"
	scopes, err := json.Marshal(scopeIDs)
	if err != nil {
		return nil, storeError(ctx, errors.Encode, op)
	}
	rows, err := r.reader.Query(ctx, listQuery, []any{sql.Named("scopes", string(scopes))})
	if err != nil {
		return nil, storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var out []masking.Rule
	for rows.Next() {
		var rule masking.Rule
		var detector string
		var lists [4]string
		s := &rule.AppliesTo
		if err := rows.Scan(&rule.ID, &rule.ScopeID, &rule.Name, &rule.Description, &detector,
			&rule.Regex, &rule.Replacement, &s.AllTargets, &lists[0], &lists[1], &lists[2], &lists[3],
			&rule.Enabled); err != nil {
			return nil, storeError(ctx, errors.Io, op)
		}
		rule.Detector = masking.DetectorKind(detector)
		for i, dst := range []*[]string{&s.TargetIDs, &s.ScopeIDs, &s.RoleIDs, &s.PrincipalIDs} {
			var ids []string
			if err := json.Unmarshal([]byte(lists[i]), &ids); err != nil {
				return nil, storeError(ctx, errors.Decode, op)
			}
			if len(ids) > 0 {
				*dst = ids
			}
		}
		out = append(out, rule)
	}
	if rows.Err() != nil {
		return nil, storeError(ctx, errors.Io, op)
	}
	return out, nil
}
