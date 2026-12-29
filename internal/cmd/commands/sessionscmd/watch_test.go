// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionscmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/sessions"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each command asks for its own action, and a refusal is shown.
func TestWatchCommand_Asks(t *testing.T) {
	for action, moderate := range map[string]bool{"observe": false, "moderate": true} {
		asked := make(chan string, 1)
		controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked <- r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"kind":"PermissionDenied","message":"Forbidden."}`)
		}))
		ui := cli.NewMockUi()
		cmd := &WatchCommand{Command: base.NewCommand(ui), Moderate: moderate}
		code := cmd.Run([]string{"-addr", controller.URL, "-keyring-type", "none", "-token", "env://HADD_TEST_WATCH_TOKEN", "-id", "s_1234567890"})
		controller.Close()
		assert.Equal(t, base.CommandApiError, code, ui.ErrorWriter.String())
		assert.Equal(t, "/v1/sessions/s_1234567890:"+action, <-asked)
		assert.Contains(t, ui.ErrorWriter.String(), "Forbidden")
	}
}

// The controller's answer is read as the client is given it.
func TestObserveTicket(t *testing.T) {
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/v1/sessions/s_1234567890:observe", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"session_id":"s_1234567890","observation_token":"tok","certificate":"AQID","worker_addresses":["w:9202"],"expiration_time":"2026-12-29T12:00:00.123456Z"}`)
	}))
	defer controller.Close()
	client, err := api.NewClient(nil)
	require.NoError(t, err)
	require.NoError(t, client.SetAddr(controller.URL))

	got, err := sessions.NewClient(client).Observe(context.Background(), "s_1234567890")
	require.NoError(t, err)
	assert.Equal(t, &sessions.ObservationTicket{
		SessionId:        "s_1234567890",
		ObservationToken: "tok",
		Certificate:      []byte{1, 2, 3},
		WorkerAddresses:  []string{"w:9202"},
		ExpirationTime:   time.Date(2026, 12, 29, 12, 0, 0, 123456000, time.UTC),
	}, got.Item)
}

func TestWatch_RefusesUnusableTickets(t *testing.T) {
	for name, ticket := range map[string]*sessions.ObservationTicket{
		"none":           nil,
		"no token":       {SessionId: "s_1", WorkerAddresses: []string{"w:1"}},
		"no worker":      {SessionId: "s_1", ObservationToken: "t"},
		"no certificate": {SessionId: "s_1", ObservationToken: "t", WorkerAddresses: []string{"w:1"}},
	} {
		reason, err := Watch(context.Background(), ticket, io.Discard)
		assert.Error(t, err, name)
		assert.Equal(t, observation.ReasonNone, reason, name)
	}
}
