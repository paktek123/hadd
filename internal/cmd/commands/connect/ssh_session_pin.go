// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"fmt"
	"os"
	"sync"
)

// pinnedHostKeys is the private known_hosts file of a session whose worker
// terminates ssh. It starts empty; the proxy adds the key of each connection
// before relaying any of the worker's bytes to ssh.
type pinnedHostKeys struct {
	alias string
	path  string
	// option is the ssh option naming path.
	option string
	mu     sync.Mutex
}

// newPinnedHostKeys creates the empty file (mode 0600) for alias.
func newPinnedHostKeys(alias string) (*pinnedHostKeys, error) {
	if !hostAliasRe.MatchString(alias) {
		return nil, fmt.Errorf("invalid host alias")
	}
	f, err := os.CreateTemp("", "hadd-known-hosts-*")
	if err != nil {
		return nil, fmt.Errorf("creating known_hosts file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("closing known_hosts file: %w", err)
	}
	option, err := userKnownHostsOption(f.Name())
	if err != nil {
		_ = os.Remove(f.Name())
		return nil, err
	}
	return &pinnedHostKeys{alias: alias, path: f.Name(), option: option}, nil
}

// Add pins the host key of one connection.
func (p *pinnedHostKeys) Add(authorizedKey string) error {
	line, err := knownHostsLine(p.alias, authorizedKey)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// No O_CREATE: a file that is gone is an error, not a new one.
	f, err := os.OpenFile(p.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("opening known_hosts file: %w", err)
	}
	_, werr := f.WriteString(line)
	if cerr := f.Close(); werr != nil || cerr != nil {
		return fmt.Errorf("writing known_hosts file")
	}
	return nil
}

// Remove deletes the file.
func (p *pinnedHostKeys) Remove() error { return os.Remove(p.path) }

// sshArgs makes ssh accept only the pinned keys. ControlPath=none keeps ssh
// from reusing a connection that was not verified against them.
func (p *pinnedHostKeys) sshArgs() []string {
	var args []string
	for _, o := range []string{
		p.option,
		"GlobalKnownHostsFile=" + os.DevNull,
		"HostKeyAlias=" + p.alias,
		"StrictHostKeyChecking=yes",
		"VerifyHostKeyDNS=no",
		"UpdateHostKeys=no",
		"ControlMaster=no",
		"ControlPath=none",
	} {
		args = append(args, "-o", o)
	}
	return args
}
