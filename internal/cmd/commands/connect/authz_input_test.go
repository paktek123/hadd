// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/mr-tron/base58"
	"github.com/paktek123/hadd/api/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTrimAuthzInput(t *testing.T) {
	// A fake authorization payload: protobuf field 1 (session id) "s_1".
	token := base58.FastBase58Encoding([]byte{0x0a, 0x03, 's', '_', '1'})
	decode := func(s string) error {
		_, err := targets.SessionAuthorization{AuthorizationToken: s}.GetSessionAuthorizationData()
		return err
	}
	require.NoError(t, decode(token))
	for _, in := range []string{token + "\n", token + "\r\n", "  " + token + " "} {
		require.Error(t, decode(in), "%q", in)
		assert.NoError(t, decode(trimAuthzInput(in)), "%q", in)
	}
	assert.Empty(t, trimAuthzInput(" \n"))
}
