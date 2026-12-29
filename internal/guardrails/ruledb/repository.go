// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package ruledb keeps stored guardrail rules in the database. Each change is
// one conditional statement, so a change applies only at the version the caller
// read.
//
// Errors come from internal/errors and wrap one of the fixed errors of this
// package or of guardrails. None wraps a database error, which can echo a
// pattern or a message.
//
// The controller reads it when it builds the rule sets of a session, and the
// guardrail rule API writes through it. It writes no audit event;
// guardrails.Admin does that before calling it.
package ruledb

import (
	"context"
	"database/sql"
	"encoding/json"
	stderrors "errors"
	"unicode/utf8"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/guardrails"
)

var (
	// ErrStore means the database could not be read or written.
	ErrStore = stderrors.New("ruledb: the rule store failed")
	// ErrVersionConflict means the stored rule is not at the given version, or
	// belongs to another scope.
	ErrVersionConflict = stderrors.New("ruledb: the rule has changed")
)

func storeError(ctx context.Context, code errors.Code, op errors.Op) error {
	return errors.New(ctx, code, op, ErrStore.Error(), errors.WithWrap(ErrStore))
}

const columns = `
public_id, scope_id, name, description, match_kind, pattern, action, all_targets,
cast(array_to_json(target_ids) as text), cast(array_to_json(selector_scope_ids) as text),
cast(array_to_json(role_ids) as text), cast(array_to_json(principal_ids) as text),
message, enabled, version`

const (
	getQuery = `select ` + columns + ` from guardrail_rule where public_id = @id`

	listQuery = `select ` + columns + ` from guardrail_rule
 where scope_id in (select jsonb_array_elements_text(cast(@scopes as jsonb)))
 order by public_id`

	insertQuery = `
insert into guardrail_rule
  (public_id, scope_id, name, description, match_kind, pattern, action, all_targets,
   target_ids, selector_scope_ids, role_ids, principal_ids, message, enabled)
values
  (@id, @scope, @name, @description, @kind, @pattern, @action, @all_targets,
   array(select jsonb_array_elements_text(cast(@target_ids as jsonb))),
   array(select jsonb_array_elements_text(cast(@scope_ids as jsonb))),
   array(select jsonb_array_elements_text(cast(@role_ids as jsonb))),
   array(select jsonb_array_elements_text(cast(@principal_ids as jsonb))),
   @message, @enabled)`

	updateQuery = `
update guardrail_rule set
  name = @name, description = @description, match_kind = @kind, pattern = @pattern,
  action = @action, all_targets = @all_targets,
  target_ids = array(select jsonb_array_elements_text(cast(@target_ids as jsonb))),
  selector_scope_ids = array(select jsonb_array_elements_text(cast(@scope_ids as jsonb))),
  role_ids = array(select jsonb_array_elements_text(cast(@role_ids as jsonb))),
  principal_ids = array(select jsonb_array_elements_text(cast(@principal_ids as jsonb))),
  message = @message, enabled = @enabled
 where public_id = @id and scope_id = @scope and version = @version`

	deleteQuery = `delete from guardrail_rule where public_id = @id and version = @version`
)

// Repository is the database-backed guardrails.RuleRepository.
type Repository struct {
	reader db.Reader
	writer db.Writer
}

var _ guardrails.RuleRepository = (*Repository)(nil)

// New returns a Repository. Both arguments are required.
func New(ctx context.Context, r db.Reader, w db.Writer) (*Repository, error) {
	const op = "ruledb.New"
	if r == nil || w == nil {
		return nil, storeError(ctx, errors.InvalidParameter, op)
	}
	return &Repository{reader: r, writer: w}, nil
}

// idList encodes ids as a JSON array. It refuses invalid UTF-8, which the
// encoder would otherwise replace, changing what the rule selects.
func idList(ctx context.Context, ids []string) (string, error) {
	const op = "ruledb.idList"
	for _, id := range ids {
		if !utf8.ValidString(id) {
			return "", storeError(ctx, errors.InvalidParameter, op)
		}
	}
	if len(ids) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return "", storeError(ctx, errors.Encode, op)
	}
	return string(b), nil
}

func ruleArgs(ctx context.Context, r guardrails.Rule) ([]any, error) {
	args := []any{
		sql.Named("id", r.ID), sql.Named("scope", r.ScopeID), sql.Named("name", r.Name),
		sql.Named("description", r.Description), sql.Named("kind", string(r.Match.Kind)),
		sql.Named("pattern", r.Match.Pattern), sql.Named("action", string(r.Action)),
		sql.Named("all_targets", r.Selectors.AllTargets), sql.Named("message", r.Message),
		sql.Named("enabled", r.Enabled),
	}
	for _, l := range []struct {
		name string
		ids  []string
	}{
		{"target_ids", r.Selectors.TargetIDs},
		{"scope_ids", r.Selectors.ScopeIDs},
		{"role_ids", r.Selectors.RoleIDs},
		{"principal_ids", r.Selectors.PrincipalIDs},
	} {
		v, err := idList(ctx, l.ids)
		if err != nil {
			return nil, err
		}
		args = append(args, sql.Named(l.name, v))
	}
	return args, nil
}

// Insert stores a new rule, which must be at version 1.
func (r *Repository) Insert(ctx context.Context, rec guardrails.StoredRuleRecord) error {
	const op = "ruledb.(Repository).Insert"
	if rec.Rule.ID == "" || rec.Rule.ScopeID == "" || rec.Version != 1 {
		return storeError(ctx, errors.InvalidParameter, op)
	}
	args, err := ruleArgs(ctx, rec.Rule)
	if err != nil {
		return err
	}
	if _, err := r.writer.Exec(ctx, insertQuery, args); err != nil {
		return storeError(ctx, errors.Io, op)
	}
	return nil
}

// Update replaces the rule if it is still at version and in the same scope.
// rec.Version must be version+1.
func (r *Repository) Update(ctx context.Context, rec guardrails.StoredRuleRecord, version uint32) error {
	const op = "ruledb.(Repository).Update"
	if rec.Rule.ID == "" || rec.Rule.ScopeID == "" || version == 0 || rec.Version != version+1 {
		return storeError(ctx, errors.InvalidParameter, op)
	}
	args, err := ruleArgs(ctx, rec.Rule)
	if err != nil {
		return err
	}
	return r.changeOne(ctx, op, updateQuery, append(args, sql.Named("version", version)))
}

// Delete removes the rule if it is still at version.
func (r *Repository) Delete(ctx context.Context, id string, version uint32) error {
	const op = "ruledb.(Repository).Delete"
	if id == "" || version == 0 {
		return storeError(ctx, errors.InvalidParameter, op)
	}
	return r.changeOne(ctx, op, deleteQuery, []any{sql.Named("id", id), sql.Named("version", version)})
}

func (r *Repository) changeOne(ctx context.Context, op errors.Op, query string, args []any) error {
	n, err := r.writer.Exec(ctx, query, args)
	switch {
	case err != nil:
		return storeError(ctx, errors.Io, op)
	case n != 1:
		return errors.New(ctx, errors.VersionMismatch, op, ErrVersionConflict.Error(), errors.WithWrap(ErrVersionConflict))
	}
	return nil
}

// Get returns one rule, or guardrails.ErrNotFound.
func (r *Repository) Get(ctx context.Context, id string) (guardrails.StoredRuleRecord, error) {
	recs, err := r.query(ctx, getQuery, sql.Named("id", id))
	switch {
	case err != nil:
		return guardrails.StoredRuleRecord{}, err
	case len(recs) == 0:
		return guardrails.StoredRuleRecord{}, errors.New(ctx, errors.RecordNotFound, "ruledb.(Repository).Get",
			guardrails.ErrNotFound.Error(), errors.WithWrap(guardrails.ErrNotFound), errors.WithoutEvent())
	}
	return recs[0], nil
}

// ListForScopes returns every rule, enabled or not, owned by one of the scopes.
// To load rules for a session, pass the target's scope and its ancestors and no
// other scope, so that a rule never reaches outside its owning scope. An empty
// list is refused rather than read as having no rules.
func (r *Repository) ListForScopes(ctx context.Context, scopeIDs []string) ([]guardrails.Rule, error) {
	const op = "ruledb.(Repository).ListForScopes"
	if len(scopeIDs) == 0 {
		return nil, storeError(ctx, errors.InvalidParameter, op)
	}
	for _, s := range scopeIDs {
		if s == "" {
			return nil, storeError(ctx, errors.InvalidParameter, op)
		}
	}
	scopes, err := idList(ctx, scopeIDs)
	if err != nil {
		return nil, err
	}
	recs, err := r.query(ctx, listQuery, sql.Named("scopes", scopes))
	if err != nil {
		return nil, err
	}
	rules := make([]guardrails.Rule, 0, len(recs))
	for _, rec := range recs {
		rules = append(rules, rec.Rule)
	}
	return rules, nil
}

// ListForProject returns every rule that may apply to a target of the project,
// and the scopes that own them: the project, its organization and global.
func (r *Repository) ListForProject(ctx context.Context, projectID string) ([]guardrails.Rule, []string, error) {
	const op = "ruledb.(Repository).ListForProject"
	if projectID == "" {
		return nil, nil, storeError(ctx, errors.InvalidParameter, op)
	}
	rows, err := r.reader.Query(ctx,
		`select parent_id from iam_scope where public_id = @id and type = 'project'`,
		[]any{sql.Named("id", projectID)})
	if err != nil {
		return nil, nil, storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var orgID string
	for rows.Next() {
		if err := rows.Scan(&orgID); err != nil {
			return nil, nil, storeError(ctx, errors.Io, op)
		}
	}
	if rows.Err() != nil || orgID == "" {
		return nil, nil, storeError(ctx, errors.Io, op)
	}
	scopes := []string{projectID, orgID, "global"}
	rules, err := r.ListForScopes(ctx, scopes)
	if err != nil {
		return nil, nil, err
	}
	return rules, scopes, nil
}

// ListRecords returns the rules owned by the scope, with their versions.
func (r *Repository) ListRecords(ctx context.Context, scopeID string) ([]guardrails.StoredRuleRecord, error) {
	const op = "ruledb.(Repository).ListRecords"
	if scopeID == "" {
		return nil, storeError(ctx, errors.InvalidParameter, op)
	}
	scopes, err := idList(ctx, []string{scopeID})
	if err != nil {
		return nil, err
	}
	return r.query(ctx, listQuery, sql.Named("scopes", scopes))
}

// Holds reports whether the user has a session that has not terminated on one
// of the targets, or any approved and unexpired access request, which can
// authorize a session that the user's roles do not.
func (r *Repository) Holds(ctx context.Context, userID string, targetIDs []string) (bool, error) {
	const op = "ruledb.(Repository).Holds"
	if userID == "" {
		return false, storeError(ctx, errors.InvalidParameter, op)
	}
	targets, err := idList(ctx, targetIDs)
	if err != nil {
		return false, err
	}
	rows, err := r.reader.Query(ctx, `
select exists (
  select 1 from session s
   where s.user_id = @user
     and s.target_id in (select jsonb_array_elements_text(cast(@targets as jsonb)))
     and not exists (select 1 from session_state st
                      where st.session_id = s.public_id and st.state = 'terminated')
) or exists (
  select 1 from access_request
   where requester_id = @user and state = 'approved' and expiry_time > now()
)`, []any{sql.Named("user", userID), sql.Named("targets", targets)})
	if err != nil {
		return false, storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var held, read bool
	for rows.Next() {
		if err := rows.Scan(&held); err != nil {
			return false, storeError(ctx, errors.Io, op)
		}
		read = true
	}
	if rows.Err() != nil || !read {
		return false, storeError(ctx, errors.Io, op)
	}
	return held, nil
}

// query returns all the rows or an error, never part of a result.
func (r *Repository) query(ctx context.Context, query string, arg sql.NamedArg) ([]guardrails.StoredRuleRecord, error) {
	const op = "ruledb.(Repository).query"
	rows, err := r.reader.Query(ctx, query, []any{arg})
	if err != nil {
		return nil, storeError(ctx, errors.Io, op)
	}
	defer rows.Close()
	var out []guardrails.StoredRuleRecord
	for rows.Next() {
		var rec guardrails.StoredRuleRecord
		var kind, action string
		var lists [4]string
		u := &rec.Rule
		if err := rows.Scan(&u.ID, &u.ScopeID, &u.Name, &u.Description, &kind, &u.Match.Pattern, &action,
			&u.Selectors.AllTargets, &lists[0], &lists[1], &lists[2], &lists[3],
			&u.Message, &u.Enabled, &rec.Version); err != nil {
			return nil, storeError(ctx, errors.Io, op)
		}
		u.Match.Kind, u.Action = guardrails.MatchKind(kind), guardrails.Action(action)
		s := &u.Selectors
		for i, dst := range []*[]string{&s.TargetIDs, &s.ScopeIDs, &s.RoleIDs, &s.PrincipalIDs} {
			var ids []string
			if err := json.Unmarshal([]byte(lists[i]), &ids); err != nil {
				return nil, storeError(ctx, errors.Decode, op)
			}
			if len(ids) > 0 {
				*dst = ids
			}
		}
		out = append(out, rec)
	}
	if rows.Err() != nil {
		return nil, storeError(ctx, errors.Io, op)
	}
	return out, nil
}
