// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"errors"
	"strings"

	"github.com/paktek123/hadd/globals"
)

// requiredForAllTargets is the only string form of a required_for selector.
const requiredForAllTargets = "all-targets"

// Errors returned by ParseRequiredFor. They are fixed strings and never carry
// ids or rule text.
var (
	ErrRequiredForInvalid = errors.New("rulesource: required_for must be \"all-targets\" or a non-empty list of target ids")
	ErrRequiredForNoRules = errors.New("rulesource: required_for set on a stanza with no rules")
)

var requiredForTargetPrefixes = []string{
	globals.TcpTargetPrefix,
	globals.SshTargetPrefix,
	globals.RdpTargetPrefix,
	globals.KubernetesTargetPrefix,
	globals.HttpTargetPrefix,
	globals.PostgresTargetPrefix,
	globals.MysqlTargetPrefix,
	globals.MongodbTargetPrefix,
	globals.RedisTargetPrefix,
	globals.MssqlTargetPrefix,
}

// RequiredFor selects the targets for which a rule set is required. The zero
// value requires it for no target. Nothing reads a selector from configuration
// yet.
type RequiredFor struct {
	all bool
	ids map[string]struct{}
}

// ParseRequiredFor validates a required_for value taken from a stanza holding
// ruleCount rules. A nil value means the key is unset. The accepted forms are
// the string "all-targets" and a non-empty list of target ids. Every other
// form is an error.
func ParseRequiredFor(raw any, ruleCount int) (RequiredFor, error) {
	if raw == nil {
		return RequiredFor{}, nil
	}
	var out RequiredFor
	switch v := raw.(type) {
	case string:
		if v != requiredForAllTargets {
			return RequiredFor{}, ErrRequiredForInvalid
		}
		out.all = true
	case []string:
		return parseRequiredForIds(v, ruleCount)
	case []any:
		ids := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return RequiredFor{}, ErrRequiredForInvalid
			}
			ids = append(ids, s)
		}
		return parseRequiredForIds(ids, ruleCount)
	default:
		return RequiredFor{}, ErrRequiredForInvalid
	}
	if ruleCount <= 0 {
		return RequiredFor{}, ErrRequiredForNoRules
	}
	return out, nil
}

func parseRequiredForIds(ids []string, ruleCount int) (RequiredFor, error) {
	if len(ids) == 0 {
		return RequiredFor{}, ErrRequiredForInvalid
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !wellFormedTargetId(id) {
			return RequiredFor{}, ErrRequiredForInvalid
		}
		set[id] = struct{}{}
	}
	if ruleCount <= 0 {
		return RequiredFor{}, ErrRequiredForNoRules
	}
	return RequiredFor{ids: set}, nil
}

// wellFormedTargetId reports whether id is a known target prefix, an
// underscore and a non-empty alphanumeric suffix.
func wellFormedTargetId(id string) bool {
	prefix, suffix, ok := strings.Cut(id, "_")
	if !ok || suffix == "" {
		return false
	}
	for _, r := range suffix {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	for _, p := range requiredForTargetPrefixes {
		if prefix == p {
			return true
		}
	}
	return false
}

// Matches reports whether the selector requires the rule set for targetId.
// Matching is exact: there are no prefixes or globs.
func (r RequiredFor) Matches(targetId string) bool {
	if r.all {
		return true
	}
	_, ok := r.ids[targetId]
	return ok
}
