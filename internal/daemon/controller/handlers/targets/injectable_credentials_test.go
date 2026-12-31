// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// A json credential can only be injected into the targets that use its token.
func TestJsonCredentialInjectableIntoTokenTargetsOnly(t *testing.T) {
	assert.Contains(t, injectableCredentialPrefixes("thttp_1234567890"), globals.JsonCredentialPrefix)
	assert.Equal(t, []string{globals.VaultCredentialLibraryPrefix, globals.JsonCredentialPrefix}, injectableCredentialPrefixes("tkube_1234567890"))
	for _, id := range []string{"ttcp_1234567890", "tssh_1234567890", "trdp_1234567890", ""} {
		assert.NotContains(t, injectableCredentialPrefixes(id), globals.JsonCredentialPrefix, id)
	}
}

func TestBearerTokenFromLibraryReachesTheWorker(t *testing.T) {
	raw, err := dynamicToWorkerCredential(t.Context(), fakeBearerToken{})
	require.NoError(t, err)
	got := &serverpb.Credential{}
	require.NoError(t, proto.Unmarshal(raw, got))
	assert.Equal(t, "t-1", got.GetBearerToken().GetToken())
}

type fakeBearerToken struct{ credential.Dynamic }

func (fakeBearerToken) Token() credential.Password { return "t-1" }
