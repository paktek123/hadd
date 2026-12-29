// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/paktek123/hadd/internal/storage/endpointlist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStorageBucketAllowedEndpoints(t *testing.T) {
	t.Parallel()
	c, err := Parse(`controller { storage_bucket_allowed_endpoints = ["https://s3.example.com"] }`)
	require.NoError(t, err)
	want, err := endpointlist.Parse([]string{"https://s3.example.com"})
	require.NoError(t, err)
	assert.Equal(t, want, c.Controller.StorageBucketAllowedEndpoints)

	_, err = Parse(`controller { storage_bucket_allowed_endpoints = ["s3.example.com"] }`)
	require.Error(t, err)
}
