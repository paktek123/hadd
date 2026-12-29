// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"strings"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/target/ssh/hostkeypolicy"
)

// policyFieldErrors validates the host key policy attributes with the rules of
// the hostkeypolicy package: when featuresEnabled (credential injection or
// session recording) a missing policy is refused; otherwise the policy is
// optional but, when present, must be valid. It returns bad fields keyed by
// API field name with fixed messages that never echo key text.
func policyFieldErrors(a *pb.SshTargetAttributes, featuresEnabled bool) map[string]string {
	bad := map[string]string{}
	// Entries are trimmed before they are stored, so check them trimmed.
	keys, cas := trimmed(a.GetHostKeyPolicyKeys()), trimmed(a.GetHostKeyPolicyCas())
	if err := hostkeypolicy.RequireForFeatures(featuresEnabled, keys, cas); err != nil {
		switch {
		case len(keys)+len(cas) == 0:
			bad[hostKeyPolicyKeysField] = "A host key policy (pinned keys or host CAs) is required."
		case len(keys) > 0 && hostkeypolicy.ValidateHostKeys(keys) != nil:
			bad[hostKeyPolicyKeysField] = "Invalid pinned host keys."
		case len(cas) > 0:
			bad[hostKeyPolicyCasField] = "Invalid host CAs."
		default:
			bad[hostKeyPolicyKeysField] = "Invalid host key policy."
		}
	}
	return bad
}

func trimmed(in []string) []string {
	var out []string
	for _, e := range in {
		out = append(out, strings.TrimSpace(e))
	}
	return out
}
