// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	apiproxy "github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A token stored next to other keys must not be printed once it has gone into
// the kubeconfig, whatever class the parser gives the credential.
func TestDropUsedCredential(t *testing.T) {
	t.Parallel()
	for name, decoded := range map[string]map[string]any{
		"unspecified":       {"token": "token"},
		"password":          {"token": "token", "password": "password"},
		"username password": {"token": "token", "username": "test", "password": "password"},
		"ssh private key":   {"token": "token", "username": "test", "private_key": "secret"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			used := &targets.SessionCredential{
				CredentialSource: &targets.CredentialSource{},
				Secret:           &targets.SessionSecret{Decoded: decoded},
			}
			other := &targets.SessionCredential{
				CredentialSource: &targets.CredentialSource{},
				Secret:           &targets.SessionSecret{Decoded: map[string]any{"password": "password"}},
			}
			creds, err := apiproxy.ParseCredentials([]*targets.SessionCredential{used, other})
			require.NoError(t, err)

			got := dropUsedCredential(creds, used).UnconsumedSessionCredentials()
			assert.Equal(t, []*targets.SessionCredential{other}, got)
		})
	}
}
