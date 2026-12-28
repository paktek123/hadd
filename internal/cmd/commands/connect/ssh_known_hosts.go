// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// maxPinnedKeyLength bounds a pinned public key line; an ed25519 key is far
// smaller.
const maxPinnedKeyLength = 1024

var hostAliasRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// writeKnownHosts writes a private (mode 0600) temporary known_hosts file
// holding only the given public key (authorized_keys format) for the host
// alias. It returns the ssh option set that pins the connection to that file
// and to that alias, and a cleanup func that removes it.
func writeKnownHosts(hostAlias, authorizedKey string) (opts []string, cleanup func(), retErr error) {
	return writeKnownHostsPort(hostAlias, "", authorizedKey)
}

// writeKnownHostsPort is writeKnownHosts for a connection to a given port. The
// entry is the plain alias for every port: when HostKeyAlias is set, ssh looks
// the host key up under the alias alone and never adds "[...]:port".
func writeKnownHostsPort(hostAlias, port, authorizedKey string) (opts []string, cleanup func(), retErr error) {
	if !hostAliasRe.MatchString(hostAlias) {
		return nil, nil, fmt.Errorf("invalid host alias")
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return nil, nil, fmt.Errorf("invalid port")
		}
	}
	line, err := knownHostsLine(hostAlias, authorizedKey)
	if err != nil {
		return nil, nil, err
	}

	// os.CreateTemp creates the file with mode 0600.
	f, err := os.CreateTemp("", "boundary-known-hosts-*")
	if err != nil {
		return nil, nil, fmt.Errorf("creating known_hosts file: %w", err)
	}
	name := f.Name()
	// Not the named result: an error return sets that to nil before the defer.
	remove := func() { _ = os.Remove(name) }
	defer func() {
		if retErr != nil {
			remove()
		}
	}()
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("writing known_hosts file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, nil, fmt.Errorf("closing known_hosts file: %w", err)
	}
	knownHosts, err := userKnownHostsOption(name)
	if err != nil {
		return nil, nil, err
	}
	return []string{
		knownHosts,
		"HostKeyAlias=" + hostAlias,
		"StrictHostKeyChecking=yes",
	}, remove, nil
}

// knownHostsLine returns the known_hosts line that pins one ed25519 public key,
// given in authorized_keys format, to hostAlias.
func knownHostsLine(hostAlias, authorizedKey string) (string, error) {
	if !hostAliasRe.MatchString(hostAlias) {
		return "", fmt.Errorf("invalid host alias")
	}
	if len(authorizedKey) > maxPinnedKeyLength {
		return "", fmt.Errorf("invalid public key")
	}
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return "", fmt.Errorf("invalid public key")
	}
	if len(options) > 0 {
		return "", fmt.Errorf("public key options are not allowed")
	}
	for _, r := range strings.TrimSpace(authorizedKey[:len(authorizedKey)-len(rest)]) + comment {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid public key")
		}
	}
	if strings.TrimSpace(string(rest)) != "" {
		return "", fmt.Errorf("exactly one public key is required")
	}
	// Only plain (non-certificate) Ed25519 keys are used for the ephemeral
	// client-facing host key.
	if pub.Type() != ssh.KeyAlgoED25519 {
		return "", fmt.Errorf("only ed25519 public keys are supported")
	}
	return hostAlias + " " + pub.Type() + " " + base64.StdEncoding.EncodeToString(pub.Marshal()) + "\n", nil
}
