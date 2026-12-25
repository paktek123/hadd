// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"testing"

	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestGuardrails_OnlyLocaleEnvIsForwarded(t *testing.T) {
	ft := newFakeTarget(t)
	client, _ := guardSession(t, ft, &guardrails.RecordingEmitter{}, WithGuardrailPrincipalId("u_1234567890"))
	sess, err := client.NewSession()
	require.NoError(t, err)

	for _, name := range []string{"PATH", "BASH_ENV", "LD_PRELOAD"} {
		assert.Error(t, sess.Setenv(name, "/tmp/x"), name)
	}
	ok, err := sess.SendRequest("env", true, []byte("junk"))
	require.NoError(t, err)
	assert.False(t, ok)
	assert.NotContains(t, reqTypes(ft), "env")

	_ = sess.Setenv("LC_ALL", "C") // the fake target itself replies false
	assert.Contains(t, reqTypes(ft), "env")

	_, err = sess.SendRequest("exec", true, ssh.Marshal(struct{ C string }{"ls"}))
	require.NoError(t, err, "a refused env request must not end the session")
}
