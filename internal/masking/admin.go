// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Rule administration for stored rules (docs/rfc/data-masking.md, decision 1).
// Every write of a stored rule goes through Admin; the masking rule API
// (internal/daemon/controller/handlers/maskingrules) builds it.

package masking

import (
	"context"
	"errors"
	"reflect"
	"slices"
)

// Errors returned by Admin. None contains a pattern, a replacement or a cause.
var (
	ErrAdminConfig  = errors.New("masking: rule administration is not fully configured")
	ErrNotFound     = errors.New("masking: rule not found")
	ErrForbidden    = errors.New("masking: not permitted")
	ErrSeparation   = errors.New("masking: you have a session this rule covers, so another administrator must weaken it")
	ErrAuditRefused = errors.New("masking: the change could not be audited; nothing changed")
	ErrStore        = errors.New("masking: the rule store failed")
)

// Verb is an administration action on rules.
type Verb string

// Verbs.
const (
	VerbCreate Verb = "create"
	VerbUpdate Verb = "update"
	VerbDelete Verb = "delete"
)

// StoredRuleRecord is a rule with the version used to detect concurrent
// changes.
type StoredRuleRecord struct {
	Rule    Rule
	Version uint32
}

// RuleChange is what gets audited: ids and versions, never a pattern or a
// replacement.
type RuleChange struct {
	ActorID, RuleID, ScopeID    string
	Verb                        Verb
	BeforeVersion, AfterVersion uint32
}

// RuleRepository stores rules. Update and Delete must apply only when the
// stored version still equals the given one.
type RuleRepository interface {
	Get(ctx context.Context, id string) (StoredRuleRecord, error)
	Insert(ctx context.Context, r StoredRuleRecord) error
	Update(ctx context.Context, r StoredRuleRecord, version uint32) error
	Delete(ctx context.Context, id string, version uint32) error
}

// Admin changes stored rules. Every dependency is required.
type Admin struct {
	Repo RuleRepository
	// Allowed reports whether the actor holds an explicit masking-rule grant
	// for the verb at the scope. A wildcard grant must not count.
	Allowed func(ctx context.Context, actorID, scopeID string, verb Verb) (bool, error)
	// Covered reports whether the actor holds an active or authorizable session
	// on any target the rule covers.
	Covered func(ctx context.Context, actorID string, rule Rule) (bool, error)
	// Audit records a change before it is applied.
	Audit func(ctx context.Context, c RuleChange) error
	// NewID returns a new rule id.
	NewID func() (string, error)
}

func (a *Admin) ready() error {
	if a == nil || a.Repo == nil || a.Allowed == nil || a.Covered == nil || a.Audit == nil || a.NewID == nil {
		return ErrAdminConfig
	}
	return nil
}

// checkStorable validates a rule whether or not it is enabled, as a session
// would compile it. Errors wrap ErrInvalidRule and hold no rule content.
func checkStorable(r Rule) error {
	if r.ScopeID == "" {
		return invalid("", "scope id is required")
	}
	r.Enabled, r.AppliesTo = true, Selectors{AllTargets: true}
	if _, err := Compile([]Rule{r}, SessionInfo{}, Limits{}); err != nil {
		return err
	}
	_, err := EncodeRules([]Rule{r})
	return err
}

func (a *Admin) authorized(ctx context.Context, actorID, scopeID string, verb Verb) bool {
	if actorID == "" || scopeID == "" {
		return false
	}
	ok, err := a.Allowed(ctx, actorID, scopeID, verb)
	return ok && err == nil
}

func (a *Admin) audit(ctx context.Context, actorID string, r Rule, verb Verb, before, after uint32) error {
	err := a.Audit(ctx, RuleChange{
		ActorID: actorID, RuleID: r.ID, ScopeID: r.ScopeID, Verb: verb,
		BeforeVersion: before, AfterVersion: after,
	})
	if err != nil {
		return ErrAuditRefused
	}
	return nil
}

// separate refuses a change that reduces redaction while the actor has a
// session the rule covers, or while that cannot be determined.
func (a *Admin) separate(ctx context.Context, actorID string, old Rule) error {
	covered, err := a.Covered(ctx, actorID, old)
	if err != nil || covered {
		return ErrSeparation
	}
	return nil
}

// Create stores a new rule. The id in r is replaced.
func (a *Admin) Create(ctx context.Context, actorID string, r Rule) (StoredRuleRecord, error) {
	if err := a.ready(); err != nil {
		return StoredRuleRecord{}, err
	}
	if !a.authorized(ctx, actorID, r.ScopeID, VerbCreate) {
		return StoredRuleRecord{}, ErrForbidden
	}
	id, err := a.NewID()
	if err != nil {
		return StoredRuleRecord{}, ErrStore
	}
	r.ID = id
	if err := checkStorable(r); err != nil {
		return StoredRuleRecord{}, err
	}
	if err := a.audit(ctx, actorID, r, VerbCreate, 0, 1); err != nil {
		return StoredRuleRecord{}, err
	}
	rec := StoredRuleRecord{Rule: r, Version: 1}
	if err := a.Repo.Insert(ctx, rec); err != nil {
		return StoredRuleRecord{}, ErrStore
	}
	return rec, nil
}

// existing loads a rule the actor may act on. A rule the actor may not act on
// looks the same as a missing one.
func (a *Admin) existing(ctx context.Context, actorID, id string, verb Verb) (StoredRuleRecord, error) {
	rec, err := a.Repo.Get(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return StoredRuleRecord{}, ErrNotFound
	case err != nil:
		return StoredRuleRecord{}, ErrStore
	case !a.authorized(ctx, actorID, rec.Rule.ScopeID, verb):
		return StoredRuleRecord{}, ErrNotFound
	}
	return rec, nil
}

// reduces reports whether replacing old with next could leave something
// unmasked that old redacts. Any change to what an enabled rule matches
// counts. The replacement does not change what is matched.
func reduces(old, next Rule) bool {
	if !old.Enabled {
		return false
	}
	s, n := old.AppliesTo, next.AppliesTo
	return !next.Enabled || old.Detector != next.Detector || old.Regex != next.Regex ||
		s.AllTargets != n.AllTargets || !slices.Equal(s.TargetIDs, n.TargetIDs) ||
		!slices.Equal(s.ScopeIDs, n.ScopeIDs) || !slices.Equal(s.RoleIDs, n.RoleIDs) ||
		!slices.Equal(s.PrincipalIDs, n.PrincipalIDs)
}

// unchanged reports whether the two rules would be stored identically. The
// store does not tell an empty list from a missing one.
func unchanged(a, b Rule) bool {
	for _, s := range []*Selectors{&a.AppliesTo, &b.AppliesTo} {
		for _, l := range []*[]string{&s.TargetIDs, &s.ScopeIDs, &s.RoleIDs, &s.PrincipalIDs} {
			if len(*l) == 0 {
				*l = nil
			}
		}
	}
	return reflect.DeepEqual(a, b)
}

// Update replaces the rule with next.ID, if it is still at version. The owning
// scope cannot change. An update that changes nothing returns the stored rule:
// nothing is written or audited, and the version stays.
func (a *Admin) Update(ctx context.Context, actorID string, next Rule, version uint32) (StoredRuleRecord, error) {
	if err := a.ready(); err != nil {
		return StoredRuleRecord{}, err
	}
	old, err := a.existing(ctx, actorID, next.ID, VerbUpdate)
	if err != nil {
		return StoredRuleRecord{}, err
	}
	if next.ScopeID != old.Rule.ScopeID || version != old.Version {
		return StoredRuleRecord{}, invalid("", "scope cannot change and the version must be current")
	}
	if err := checkStorable(next); err != nil {
		return StoredRuleRecord{}, err
	}
	// The database keeps the version of a row that does not change, so it must
	// not be reported or audited as a new one.
	if unchanged(old.Rule, next) {
		return old, nil
	}
	if reduces(old.Rule, next) {
		if err := a.separate(ctx, actorID, old.Rule); err != nil {
			return StoredRuleRecord{}, err
		}
	}
	rec := StoredRuleRecord{Rule: next, Version: version + 1}
	if err := a.audit(ctx, actorID, next, VerbUpdate, version, rec.Version); err != nil {
		return StoredRuleRecord{}, err
	}
	if err := a.Repo.Update(ctx, rec, version); err != nil {
		return StoredRuleRecord{}, ErrStore
	}
	return rec, nil
}

// Delete removes a rule, if it is still at version.
func (a *Admin) Delete(ctx context.Context, actorID, id string, version uint32) error {
	if err := a.ready(); err != nil {
		return err
	}
	old, err := a.existing(ctx, actorID, id, VerbDelete)
	if err != nil {
		return err
	}
	if version != old.Version {
		return invalid("", "the version must be current")
	}
	if old.Rule.Enabled {
		if err := a.separate(ctx, actorID, old.Rule); err != nil {
			return err
		}
	}
	if err := a.audit(ctx, actorID, old.Rule, VerbDelete, version, 0); err != nil {
		return err
	}
	if err := a.Repo.Delete(ctx, id, version); err != nil {
		return ErrStore
	}
	return nil
}
