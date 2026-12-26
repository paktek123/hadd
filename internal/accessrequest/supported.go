// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/action"
)

// ErrUnsupported reports a request that asks for access the grant overlay does
// not apply. Accepting it would let approvers believe they granted something
// that nothing enforces.
var ErrUnsupported = errors.New("accessrequest: not yet supported")

// checkSupported accepts only what the overlay enforces: a project scope and
// grants whose only action is authorize-session. The errors name the field and
// rule, never the grant.
func checkSupported(scopeId string, grants []string) error {
	if id, ok := strings.CutPrefix(scopeId, globals.ProjectPrefix+"_"); !ok || id == "" {
		return fmt.Errorf("%w: scope_id must be a project scope", ErrUnsupported)
	}
	for i, s := range grants {
		if !plainGrant(s) {
			return fmt.Errorf("%w: grants[%d] must be written as ids=...;type=...;actions=..., each key at most once, with no other keys, no spaces around keys and no trailing semicolon", ErrUnsupported, i)
		}
		g, err := perms.Parse(context.Background(), perms.GrantTuple{
			RoleScopeId:  scopeId,
			GrantScopeId: scopeId,
			Grant:        s,
		})
		if err != nil {
			return fmt.Errorf("%w: grants[%d] does not parse", ErrUnsupported, i)
		}
		actions, _ := g.Actions()
		if len(actions) != 1 || actions[0] != action.AuthorizeSession {
			return fmt.Errorf("%w: grants[%d] actions must be exactly authorize-session", ErrUnsupported, i)
		}
		// A repeated or differently cased action parses to the same grant but
		// the audit log cannot show it.
		if !strings.Contains(";"+s+";", ";actions="+action.AuthorizeSession.String()+";") {
			return fmt.Errorf("%w: grants[%d] actions must be exactly authorize-session", ErrUnsupported, i)
		}
	}
	return nil
}

// The values the audit log can show. They match the controller's audit filter.
var (
	plainIds  = regexp.MustCompile(`^[A-Za-z0-9_*,]+$`)
	plainType = regexp.MustCompile(`^[a-z-]+$`)
)

// plainGrant reports whether s is the text form with only the id (or ids),
// type and actions keys, each at most once. That is the form the audit log can
// show: a JSON grant, another key or a repeated key (the last value wins) would
// leave the log or an approver with something else than what is granted.
func plainGrant(s string) bool {
	seen := map[string]bool{}
	for _, seg := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(seg, "=")
		if k == "ids" {
			k = "id"
		}
		if !ok || v == "" || (k != "id" && k != "type" && k != "actions") || seen[k] {
			return false
		}
		// Other spellings, such as "Target" or a repeated action, parse to
		// the same grant but cannot be written to the audit log.
		if (k == "id" && !plainIds.MatchString(v)) || (k == "type" && !plainType.MatchString(v)) {
			return false
		}
		seen[k] = true
	}
	return true
}
