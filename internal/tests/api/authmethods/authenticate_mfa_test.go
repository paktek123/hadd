// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods_test

import (
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/api/authtokens"
	"github.com/paktek123/hadd/internal/auth/mfa/mfastore"
	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuthenticate_Mfa drives the two step login over HTTP and checks that
// neither the challenge nor the code reaches the audit log.
func TestAuthenticate_Mfa(t *testing.T) {
	eventConfig := event.TestEventerConfig(t, "TestAuthenticateMfa", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestAuthenticateMfa", event.WithEventerConfig(&eventConfig.EventerConfig)))
	tcConfig, err := config.DevController()
	require.NoError(t, err)
	tcConfig.Eventing = &eventConfig.EventerConfig
	tc := controller.NewTestController(t, &controller.TestControllerOpts{Config: tcConfig})
	defer tc.Shutdown()
	methods := authmethods.NewClient(tc.Client())
	methodId := tc.Server().DevPasswordAuthMethodId
	password := map[string]any{"login_name": "user", "password": "passpass"}

	rw := db.New(tc.DbConn())
	factors, err := mfastore.NewRepository(tc.Context(), rw, rw, tc.Kms())
	require.NoError(t, err)
	secret, err := factors.StartEnrolment(tc.Context(), tc.Server().DevUnprivilegedPasswordAccountId)
	require.NoError(t, err)
	code, err := totp.Code(secret, time.Now())
	require.NoError(t, err)
	recovery, err := factors.Confirm(tc.Context(), tc.Server().DevUnprivilegedPasswordAccountId, code)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(eventConfig.AuditEvents.Name(), nil, 0o600))
	first, err := methods.Authenticate(tc.Context(), methodId, "login", password)
	require.NoError(t, err)
	assert.Equal(t, true, first.Attributes["mfa_required"])
	assert.NotContains(t, first.Attributes, "token")
	challenge, ok := first.Attributes["challenge"].(string)
	require.True(t, ok)

	second, err := methods.Authenticate(tc.Context(), methodId, "mfa", map[string]any{"challenge": challenge, "recovery_code": recovery[0]})
	require.NoError(t, err)
	token := new(authtokens.AuthToken)
	require.NoError(t, json.Unmarshal(second.GetRawAttributes(), token))
	assert.NotEmpty(t, token.Token)

	audit, err := os.ReadFile(eventConfig.AuditEvents.Name())
	require.NoError(t, err)
	require.NotEmpty(t, audit)
	assert.NotContains(t, string(audit), challenge)
	assert.NotContains(t, string(audit), recovery[0])
}
