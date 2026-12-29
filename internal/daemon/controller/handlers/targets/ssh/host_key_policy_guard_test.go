// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The host key policy attributes are accepted only when valid, and a refusal
// never echoes the entry.
func TestHostKeyPolicyAttributes(t *testing.T) {
	const canary = "ssh-ed25519 AAAA-canary"
	keys := &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{canary}}
	cas := &pb.SshTargetAttributes{HostKeyPolicyCas: []string{canary}}
	valid := &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{testHostKey + "\n"}}

	for name, bad := range map[string]map[string]string{
		"create keys": (&attribute{keys}).Vet(),
		"update keys": (&attribute{keys}).VetForUpdate([]string{hostKeyPolicyKeysField}),
		"create cas":  (&attribute{cas}).Vet(),
		"update cas":  (&attribute{cas}).VetForUpdate([]string{hostKeyPolicyCasField}),
	} {
		require.Len(t, bad, 1, name)
		for _, msg := range bad {
			assert.NotContains(t, msg, "canary", name)
		}
	}
	assert.Empty(t, (&attribute{valid}).Vet())
	assert.Empty(t, (&attribute{valid}).VetForUpdate([]string{hostKeyPolicyKeysField}))
	assert.Empty(t, (&attribute{&pb.SshTargetAttributes{}}).Vet())
	// An entry outside the mask is not looked at.
	assert.Empty(t, (&attribute{keys}).VetForUpdate([]string{hostKeyPolicyCasField}))
}

const testHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
