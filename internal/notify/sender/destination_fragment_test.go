// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDestinationRefusesUrlFragment(t *testing.T) {
	d := Destination{Name: "ops", Type: "webhook", URL: "https://hooks.example.com/x", SecretRef: "env://HOOK_SECRET"}
	assert.NoError(t, d.Validate())
	d.URL += "#f"
	assert.ErrorContains(t, d.Validate(), "fragment")
}
