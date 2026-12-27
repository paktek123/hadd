// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserKnownHostsOption(t *testing.T) {
	for path, want := range map[string]string{
		"/tmp/kh":                   `UserKnownHostsFile="/tmp/kh"`,
		"/tmp/a b/kh":               `UserKnownHostsFile="/tmp/a b/kh"`,
		"/tmp/100%/kh":              `UserKnownHostsFile="/tmp/100%%/kh"`,
		`C:\Users\A B\AppData\kh`:   `UserKnownHostsFile="C:\Users\A B\AppData\kh"`,
		"/tmp/it's $HOME, not }/kh": `UserKnownHostsFile="/tmp/it's $HOME, not }/kh"`,
	} {
		got, err := userKnownHostsOption(path)
		require.NoError(t, err, path)
		assert.Equal(t, want, got)
	}
	for _, path := range []string{"", `/tmp/"/kh`, "/tmp/\n/kh", "/tmp/\x00/kh", "/tmp/${HOME}/kh", `\\server\share\kh`, `C:\tmp\`} {
		_, err := userKnownHostsOption(path)
		assert.Error(t, err, path)
	}
}

// ssh itself reads back the path that was given.
func TestUserKnownHostsOption_ssh(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("no OpenSSH client to check with")
	}
	path := filepath.Join(t.TempDir(), "a b 100%x", "kh")
	option, err := userKnownHostsOption(path)
	require.NoError(t, err)
	out, err := exec.Command(ssh, "-F", os.DevNull, "-G", "-o", option, "host.invalid").Output()
	require.NoError(t, err)
	var got string
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(line, "userknownhostsfile "); ok {
			got = strings.TrimSpace(v)
		}
	}
	assert.Equal(t, path, got)
}

// Both writers of the option work with a temporary directory with a space.
func TestKnownHostsFilesUnderPathWithSpace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a b")
	require.NoError(t, os.Mkdir(dir, 0o700))
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)

	p, err := newPinnedHostKeys("hadd-session-1")
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Remove() })
	args := p.sshArgs()
	want, err := userKnownHostsOption(p.path)
	require.NoError(t, err)
	assert.Contains(t, args, want)
	assert.Contains(t, want, "a b")

	opts, cleanup, err := writeKnownHosts("hadd-session-1", testAuthorizedKey(t))
	require.NoError(t, err)
	t.Cleanup(cleanup)
	assert.Contains(t, opts[0], `a b`)
	assert.True(t, strings.HasSuffix(opts[0], `"`))
}

// A temporary directory ssh can not be told about is an error, and no file is
// left in it.
func TestKnownHostsFilesUnderRefusedPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the directory name is not valid on Windows")
	}
	dir := filepath.Join(t.TempDir(), "${x}")
	require.NoError(t, os.Mkdir(dir, 0o700))
	t.Setenv("TMPDIR", dir)

	_, cleanup, err := writeKnownHosts("hadd-session-1", testAuthorizedKey(t))
	require.Error(t, err)
	assert.Nil(t, cleanup)

	_, err = newPinnedHostKeys("hadd-session-1")
	require.Error(t, err)

	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, left)
}
