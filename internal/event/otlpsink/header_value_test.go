// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A value net/http would reject on every request is refused at build time.
func TestNew_HeaderValueControlCharacters(t *testing.T) {
	for _, v := range []string{"a\x00b", "a\x7fb", "a\x01b", "a\nb"} {
		_, err := New(Config{URL: "https://example.com", Headers: map[string]string{"X-Api-Key": v}})
		assert.ErrorIs(t, err, ErrInvalidConfig)
		assert.NotContains(t, err.Error(), v)
	}
	_, err := New(Config{URL: "https://example.com", Headers: map[string]string{"X-Api-Key": "a\tb"}})
	assert.NoError(t, err)
}
