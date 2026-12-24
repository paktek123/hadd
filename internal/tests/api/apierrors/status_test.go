// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package apierrors_test checks the HTTP status of refusals over the API.
package apierrors_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccessRequestRefusalStatus(t *testing.T) {
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.AccessRequests = &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}
	tc := controller.NewTestController(t, &controller.TestControllerOpts{
		Config: conf,
		Logger: hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error}),
	})
	client := tc.Client().Clone()
	client.SetToken(tc.Token().Token)
	requests := accessrequests.NewClient(client)

	check := func(t *testing.T, err error, status int, kind string) {
		t.Helper()
		require.Error(t, err)
		apiErr := api.AsServerError(err)
		require.NotNil(t, apiErr)
		assert.Equal(t, status, apiErr.Response().StatusCode())
		assert.Equal(t, kind, apiErr.Kind)
		assert.NotContains(t, apiErr.Message, "rpc error")
	}

	// The dev admin holds only wildcard grants, which never cover these.
	_, err = requests.List(tc.Context(), "p_1234567890")
	check(t, err, http.StatusForbidden, "PermissionDenied")
	_, err = requests.Read(tc.Context(), "ar_1234567890")
	check(t, err, http.StatusNotFound, "NotFound")
}
