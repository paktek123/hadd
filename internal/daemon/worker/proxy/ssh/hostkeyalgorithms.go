// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"slices"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/hostkey"
	"github.com/paktek123/hadd/internal/target/ssh/hostkeypolicy"
	"golang.org/x/crypto/ssh"
)

// hostKeyAlgorithms returns the host key algorithms to offer a target, in
// order of preference, so that it presents a key the policy can accept:
// certificates when host CAs are configured, then the types of the pinned keys,
// then the rest. The others stay on offer so that an untrusted key still
// reaches the callback and is reported. This only orders the negotiation; the
// host key callback still decides what is trusted.
func hostKeyAlgorithms(p hostkey.Policy) []string {
	var out []string
	if len(p.HostCAs) > 0 {
		out = append(out,
			ssh.CertAlgoED25519v01,
			ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01,
			ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01,
		)
	}
	types := map[string]bool{}
	for _, entry := range p.PinnedKeys {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(entry))
		if err != nil {
			continue // hostkey.New has already refused such a policy
		}
		types[k.Type()] = true
	}
	if types[ssh.KeyAlgoRSA] {
		types[ssh.KeyAlgoRSASHA512], types[ssh.KeyAlgoRSASHA256] = true, true
	}
	// Pinned types first; SHA-1 ssh-rsa stays excluded by the shared list.
	plain := hostkeypolicy.HostKeyAlgorithms()
	slices.SortStableFunc(plain, func(x, y string) int {
		switch {
		case types[x] == types[y]:
			return 0
		case types[x]:
			return -1
		default:
			return 1
		}
	})
	return append(out, plain...)
}
