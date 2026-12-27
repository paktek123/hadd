// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"strings"
	"sync"

	"github.com/paktek123/hadd/internal/credential/vaultversions"
	"github.com/paktek123/hadd/internal/event"
)

// maxServerVersionLength bounds the server supplied text put in an event.
const maxServerVersionLength = 64

// versionWarned holds the ids of the stores this process already warned
// about.
var versionWarned sync.Map

// serverVersioner is the part of a Vault client that reports the release of
// the server.
type serverVersioner interface {
	serverVersion() (string, error)
}

// serverVersion reads the release of the server from /sys/health.
func (c *client) serverVersion() (string, error) {
	h, err := c.cl.Sys().Health()
	if err != nil || h == nil {
		return "", err
	}
	return h.Version, nil
}

// testedRelease reports whether the release line (major.minor) of version is
// one that CI tests against.
func testedRelease(version string) bool {
	line := func(v string) string {
		parts := strings.SplitN(v, ".", 3)
		if len(parts) < 2 {
			return ""
		}
		return parts[0] + "." + parts[1]
	}
	got := line(version)
	for _, v := range vaultversions.Supported() {
		if got != "" && line(v) == got {
			return true
		}
	}
	return false
}

// warnUntestedServer writes one system event per credential store in seen when
// the server's release is not a tested one. It never fails: a version that can
// not be read changes nothing.
func warnUntestedServer(ctx context.Context, seen *sync.Map, storeId string, c vaultClient) {
	const op = "vault.warnUntestedServer"
	v, ok := c.(serverVersioner)
	if !ok {
		return
	}
	if _, done := seen.Load(storeId); done {
		return
	}
	version, err := v.serverVersion()
	if err != nil || version == "" || testedRelease(version) {
		return
	}
	if len(version) > maxServerVersionLength {
		version = version[:maxServerVersionLength]
	}
	if _, done := seen.LoadOrStore(storeId, struct{}{}); done {
		return
	}
	event.WriteSysEvent(ctx, op, "Vault server release has not been tested with hadd",
		"credential store id", storeId, "vault version", version)
}
