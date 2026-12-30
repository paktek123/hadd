// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// A moderated connection starts nothing a moderator would not be shown.
func TestServe_ModeratedCarriesTerminalsOnly(t *testing.T) {
	str := func(v string) []byte { return ssh.Marshal(struct{ V string }{v}) }
	for name, tc := range map[string]struct {
		pty     bool
		request string
		payload []byte
		allowed bool
	}{
		"shell with a terminal":    {true, "shell", nil, true},
		"command with a terminal":  {true, "exec", str("top"), true},
		"shell without a terminal": {false, "shell", nil, false},
		"command without one":      {false, "exec", str("cat /etc/passwd"), false},
		"file transfer":            {false, "exec", str("scp -f file"), false},
		"sftp":                     {false, "subsystem", str("sftp"), false},
		"sftp with a terminal":     {true, "subsystem", str("sftp"), false},
		"environment":              {false, "env", ssh.Marshal(struct{ K, V string }{"BASH_ENV", "/tmp/x"}), false},
		"agent forwarding":         {true, "auth-agent-req@openssh.com", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			ft := newFakeTarget(t)
			ft.acceptPrograms = true
			// Even a policy that allows forwarding is narrowed.
			p := DefaultPolicy()
			p.AllowedChannelTypes = append(p.AllowedChannelTypes, "direct-tcpip")
			p.AllowedChannelRequests = append(p.AllowedChannelRequests, "auth-agent-req@openssh.com")
			client, _ := startServe(t, context.Background(), okAuth(), ft, WithPolicy(p), withOutputTee(observe.New()), withModerated())

			_, _, err := client.OpenChannel("direct-tcpip", nil)
			assert.Error(t, err)

			sess, err := client.NewSession()
			require.NoError(t, err)
			if tc.pty {
				require.NoError(t, sess.RequestPty("xterm", 24, 80, nil))
			}
			ok, err := sess.SendRequest(tc.request, true, tc.payload)
			require.NoError(t, err)
			assert.Equal(t, tc.allowed, ok)
		})
	}
}
