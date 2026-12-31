// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"regexp"
	"slices"
	"strings"

	"github.com/paktek123/hadd/globals"
)

var targetIdShape = regexp.MustCompile(`^(` + strings.Join([]string{
	globals.TcpTargetPrefix, globals.SshTargetPrefix, globals.RdpTargetPrefix, globals.KubernetesTargetPrefix, globals.HttpTargetPrefix, globals.PostgresTargetPrefix, globals.MysqlTargetPrefix, globals.MongodbTargetPrefix, globals.RedisTargetPrefix, globals.MssqlTargetPrefix,
}, "|") + `)_[A-Za-z0-9]{10}$`)

// RequestedTargets returns every target the request asks for, so that it can be
// shown to an approver. all is true when it asks for all targets of its scope.
// ok is false when the grants cannot be listed in full as target ids, and then
// nothing about the targets may be presented as complete.
func RequestedTargets(req Request) (ids []string, all, ok bool) {
	if len(req.Grants) == 0 || checkSupported(req.ScopeId, req.Grants) != nil {
		return nil, false, false
	}
	for _, grant := range req.Grants {
		named := false
		for _, seg := range strings.Split(grant, ";") {
			k, v, _ := strings.Cut(seg, "=")
			if k != "id" && k != "ids" {
				continue
			}
			named = true
			for _, id := range strings.Split(v, ",") {
				switch {
				case id == "*":
					all = true
				case targetIdShape.MatchString(id):
					ids = append(ids, id)
				default:
					return nil, false, false
				}
			}
		}
		if !named {
			return nil, false, false
		}
	}
	if all {
		return nil, true, true
	}
	slices.Sort(ids)
	return slices.Compact(ids), false, true
}
