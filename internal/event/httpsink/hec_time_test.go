// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package httpsink

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBody_HECTime(t *testing.T) {
	t.Parallel()
	s := &Sender{format: FormatHEC}
	got := string(s.body([][]byte{
		[]byte(`{"time":"2026-01-02T03:04:05.006789Z"}`),
		[]byte(`{"time":"yesterday"}`),
		[]byte(`{"time":"1900-01-01T00:00:00Z"}`),
	}))
	assert.Equal(t, `{"time":1767323045.006,"event":{"time":"2026-01-02T03:04:05.006789Z"}}`+
		`{"event":{"time":"yesterday"}}`+
		`{"event":{"time":"1900-01-01T00:00:00Z"}}`, got)

	js := &Sender{format: FormatJSON}
	assert.Equal(t, `[{"time":"2026-01-02T03:04:05Z"}]`, string(js.body([][]byte{[]byte(`{"time":"2026-01-02T03:04:05Z"}`)})))
}
