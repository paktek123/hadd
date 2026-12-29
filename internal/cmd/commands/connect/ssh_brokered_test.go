// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"os"
	"slices"
	"testing"

	apiproxy "github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/targets"
	// Registers the subtype of ssh target ids, as the hadd binary does
	_ "github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSshBuildArgsBrokeredCredentials(t *testing.T) {
	// Target ids carry the subtype.
	for _, targetId := range []string{"tssh_1234567890", "ttcp_1234567890"} {
		newCommand := func() *Command {
			return &Command{sessInfo: SessionInfo{TargetId: targetId, Type: targetId[1:4]}}
		}

		t.Run(targetId+" private key", func(t *testing.T) {
			c := newCommand()
			creds := apiproxy.Credentials{SshPrivateKey: []apiproxy.SshPrivateKey{{
				Username:   "user",
				PrivateKey: "key",
				Raw:        &targets.SessionCredential{},
			}}}
			args, _, got, err := (&sshFlags{flagSshStyle: "ssh"}).buildArgs(c, "22", "127.0.0.1", "", creds)
			require.NoError(t, err)
			t.Cleanup(func() {
				for _, f := range c.cleanupFuncs {
					require.NoError(t, f())
				}
			})

			i := slices.Index(args, "-i")
			require.GreaterOrEqual(t, i, 0, "args: %v", args)
			b, err := os.ReadFile(args[i+1])
			require.NoError(t, err)
			assert.Equal(t, "key\n", string(b))
			assert.Subset(t, args, []string{"-l", "user"})
			assert.True(t, got.SshPrivateKey[0].Consumed)
		})

		t.Run(targetId+" sshpass", func(t *testing.T) {
			creds := apiproxy.Credentials{UsernamePassword: []apiproxy.UsernamePassword{{
				Username: "user",
				Password: "password",
				Raw:      &targets.SessionCredential{},
			}}}
			args, envs, got, err := (&sshFlags{flagSshStyle: "sshpass"}).buildArgs(newCommand(), "22", "127.0.0.1", "", creds)
			require.NoError(t, err)
			assert.Equal(t, []string{"SSHPASS=password"}, envs)
			assert.Subset(t, args, []string{"-l", "user"})
			assert.True(t, got.UsernamePassword[0].Consumed)
		})
	}
}

func TestSshBuildArgsWorkerSignsIn(t *testing.T) {
	c := &Command{sessInfo: SessionInfo{TargetId: "tssh_1234567890", Type: "ssh", SshWorkerHostKey: true}}
	c.pinned = &pinnedHostKeys{alias: "s_1", path: "/tmp/kh"}
	creds := apiproxy.Credentials{SshPrivateKey: []apiproxy.SshPrivateKey{{
		Username:   "user",
		PrivateKey: "key",
		Raw:        &targets.SessionCredential{},
	}}}
	args, _, got, err := (&sshFlags{flagSshStyle: "ssh"}).buildArgs(c, "22", "127.0.0.1", "", creds)
	require.NoError(t, err)
	assert.NotContains(t, args, "-i")
	assert.False(t, got.SshPrivateKey[0].Consumed, "an unused credential is still shown")
}
