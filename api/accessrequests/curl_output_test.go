// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"net/http"
	"testing"

	"github.com/paktek123/hadd/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With curl output on, a decision made with automatic versioning still reads
// the version and prints the POST, not the read.
func TestCurlOutputShowsTheDecisionNotTheRead(t *testing.T) {
	var methods []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ar_1234567890","version":7}`))
	})
	c.client.SetOutputCurlString(true)
	_, err := c.Approve(context.Background(), "ar_1234567890", 0, WithAutomaticVersioning(true))
	require.Error(t, err)
	assert.Contains(t, err.Error(), api.ErrOutputStringRequest)
	assert.Equal(t, []string{http.MethodGet}, methods, "the read is sent, the POST only printed")
}
