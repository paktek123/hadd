// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The API sends int64 values as JSON strings.
func TestRunbookDecodesIntegerParameterBounds(t *testing.T) {
	var r Runbook
	require.NoError(t, json.Unmarshal([]byte(`{"parameters":[{"name":"n","type":"int","min":"1","max":"9"}]}`), &r))
	require.Len(t, r.Parameters, 1)
	assert.EqualValues(t, 1, r.Parameters[0].Min)
	assert.EqualValues(t, 9, r.Parameters[0].Max)
}

// Requests carry the bounds as strings too, which the server accepts.
func TestRunbookParameterEncodesIntegerBoundsAsStrings(t *testing.T) {
	b, err := json.Marshal(RunbookParameter{Name: "n", Type: "int", Min: 1, Max: 9})
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"n","type":"int","min":"1","max":"9"}`, string(b))
}
