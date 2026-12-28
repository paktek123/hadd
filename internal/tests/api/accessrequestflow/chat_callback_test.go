// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestflow

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/paktek123/hadd/internal/notify/sender"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test listener is plain HTTP, so a registered callback refuses with 403,
// which also shows it is on the API listener.
func TestChatCallbackIsServedOnlyWhenConfigured(t *testing.T) {
	t.Setenv("CHAT_FLOW_TOKEN", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	t.Setenv("CHAT_FLOW_WEBHOOK", "0123456789abcdef0123456789abcdef")
	conf, err := config.DevController(config.WithAuditEventsEnabled(true))
	require.NoError(t, err)
	conf.AccessRequests = &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}
	conf.Notifiers = []sender.Destination{{Name: "reviewers", Type: sender.TypeTeams, URL: "https://teams.example.com/hook", SecretRef: "env://CHAT_FLOW_WEBHOOK"}}
	conf.ChatCallbacks = []config.ChatCallback{{
		Name: "reviewers", Provider: identity.Teams, Notifier: "reviewers", SecretRef: "env://CHAT_FLOW_TOKEN",
		Users: []identity.Entry{{
			Provider: identity.Teams, Workspace: "11111111-1111-1111-1111-111111111111",
			ChatUser: "22222222-2222-2222-2222-222222222222", UserID: "u_1234567890",
		}},
	}}
	tc := controller.NewTestController(t, &controller.TestControllerOpts{Config: conf})
	t.Cleanup(tc.Shutdown)

	post := func(path string) int {
		resp, err := http.Post(tc.ApiAddrs()[0]+path, "application/json", strings.NewReader("{}"))
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusForbidden, post("/v1/chat-callbacks/reviewers"))
	assert.Equal(t, http.StatusNotFound, post("/v1/chat-callbacks/other"))
}
