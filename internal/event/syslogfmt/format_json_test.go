// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package syslogfmt

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatKeepsJSONValid(t *testing.T) {
	in := "{\n  \"msg\": \"say \\\"hi\\\" \\\\ \u2028\u202e\u007f\"\n}\n"
	require.True(t, json.Valid([]byte(in)))
	b, err := Format(Message{Facility: 1, Severity: 6, Timestamp: time.Unix(0, 0), Msg: in})
	require.NoError(t, err)
	out := string(b)
	i := strings.Index(out, "{")
	require.Positive(t, i)
	body := out[i:]
	assert.NotContains(t, body, "\n")
	for _, r := range []string{"\u2028", "\u202e", "\u007f"} {
		assert.NotContains(t, body, r)
	}
	var want, got map[string]string
	require.NoError(t, json.Unmarshal([]byte(in), &want))
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	assert.Equal(t, want, got)
}
