// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package ruledb reads stored analyzer rules from the database. The controller
// reads them when it builds the rule sets of a session. Nothing writes them
// yet.
//
// Errors come from internal/errors and wrap ErrStore. None wraps a database
// error, which can echo a trigger word.
package ruledb

import (
	"context"
	"database/sql"
	"encoding/json"
	stderrors "errors"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// ErrStore means the database could not be read.
var ErrStore = stderrors.New("ruledb: the analyzer rule store failed")

func storeError(ctx context.Context, code errors.Code, op errors.Op) error {
	return errors.New(ctx, code, op, ErrStore.Error(), errors.WithWrap(ErrStore))
}

// A rule counts only for targets in its own scope or below it.
const (
	orgQuery = `select parent_id from iam_scope where public_id = @id and type = 'project'`

	listQuery = `
select public_id, all_statements, cast(array_to_json(triggers) as text),
       low_action, medium_action, high_action
  from analyzer_rule
 where enabled
   and @target = any(target_ids)
   and scope_id in (@project, @org, 'global')
 order by public_id`
)

// Repository reads stored analyzer rules.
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

// ListForTarget returns the enabled rules that name the target of the project,
// of the project, its organization and global, ordered by id. Each names only
// targetId. The rules are not validated here: aianalyzer.Combine does that.
func (r *Repository) ListForTarget(ctx context.Context, projectId, targetId string) ([]aianalyzer.PolicyRule, error) {
	const op = "ruledb.(Repository).ListForTarget"
	if projectId == "" || targetId == "" {
		return nil, storeError(ctx, errors.InvalidParameter, op)
	}
	orgId, err := r.organization(ctx, projectId)
	if err != nil {
		return nil, err
	}
	rows, err := r.reader.Query(ctx, listQuery, []any{
		sql.Named("target", targetId), sql.Named("project", projectId), sql.Named("org", orgId),
	})
	if err != nil {
		return nil, storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var out []aianalyzer.PolicyRule
	for rows.Next() {
		var id, triggers, low, medium, high string
		var all bool
		if err := rows.Scan(&id, &all, &triggers, &low, &medium, &high); err != nil {
			return nil, storeError(ctx, errors.Io, op)
		}
		rule := aianalyzer.PolicyRule{
			Id:            id,
			TargetIds:     []string{targetId},
			AllStatements: all,
			Actions: map[aianalyzer.Level]aianalyzer.Action{
				aianalyzer.LevelLow:    aianalyzer.Action(low),
				aianalyzer.LevelMedium: aianalyzer.Action(medium),
				aianalyzer.LevelHigh:   aianalyzer.Action(high),
			},
		}
		if err := json.Unmarshal([]byte(triggers), &rule.Triggers); err != nil {
			return nil, storeError(ctx, errors.Decode, op)
		}
		out = append(out, rule)
	}
	if rows.Err() != nil {
		return nil, storeError(ctx, errors.Io, op)
	}
	return out, nil
}

func (r *Repository) organization(ctx context.Context, projectId string) (string, error) {
	const op = "ruledb.(Repository).organization"
	rows, err := r.reader.Query(ctx, orgQuery, []any{sql.Named("id", projectId)})
	if err != nil {
		return "", storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var orgId string
	for rows.Next() {
		if err := rows.Scan(&orgId); err != nil {
			return "", storeError(ctx, errors.Io, op)
		}
	}
	if rows.Err() != nil || orgId == "" {
		return "", storeError(ctx, errors.Io, op)
	}
	return orgId, nil
}
