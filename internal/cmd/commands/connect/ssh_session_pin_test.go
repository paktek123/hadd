// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestPinnedHostKeys(t *testing.T) {
	newKey := func() string {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		k, err := ssh.NewPublicKey(pub)
		require.NoError(t, err)
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	p, err := newPinnedHostKeys("s_1234567890")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(p.path) })

	require.Error(t, p.Add(""))
	require.Error(t, p.Add("junk"))
	b, err := os.ReadFile(p.path)
	require.NoError(t, err)
	assert.Empty(t, b, "nothing is trusted before a key arrives")

	a, c := newKey(), newKey()
	require.NoError(t, p.Add(a))
	require.NoError(t, p.Add(c))
	b, err = os.ReadFile(p.path)
	require.NoError(t, err)
	assert.Equal(t, "s_1234567890 "+a+"\ns_1234567890 "+c+"\n", string(b))

	args := p.sshArgs()
	assert.Contains(t, args, "StrictHostKeyChecking=yes")
	assert.Contains(t, args, `UserKnownHostsFile="`+p.path+`"`)
	assert.NotContains(t, args, "NoHostAuthenticationForLocalhost=yes")

	require.NoError(t, p.Remove())
	assert.Error(t, p.Add(a), "a removed file is not recreated")
	_, err = newPinnedHostKeys("bad alias")
	assert.Error(t, err)
}

func TestSshBuildArgsPinned(t *testing.T) {
	p := &pinnedHostKeys{alias: "s_1", path: "/tmp/kh"}
	c := &Command{}
	c.sessInfo = SessionInfo{Type: "ssh", TargetId: "tssh_1234567890", SshWorkerHostKey: true}

	_, _, _, err := (&sshFlags{flagSshStyle: "ssh"}).buildArgs(c, "22", "127.0.0.1", "", proxy.Credentials{})
	require.Error(t, err, "no file to pin to")

	c.pinned = p
	args, _, _, err := (&sshFlags{flagSshStyle: "ssh"}).buildArgs(c, "22", "127.0.0.1", "", proxy.Credentials{})
	require.NoError(t, err)
	assert.Contains(t, args, "StrictHostKeyChecking=yes")
	assert.NotContains(t, args, "NoHostAuthenticationForLocalhost=yes")

	for _, style := range []string{"putty", "sshpass"} {
		_, _, _, err := (&sshFlags{flagSshStyle: style}).buildArgs(c, "22", "127.0.0.1", "", proxy.Credentials{})
		assert.Error(t, err, style)
	}
}
