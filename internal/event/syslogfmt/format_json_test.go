// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package syslogfmt

import (
	"encoding/json"
	"fmt"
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

func TestBodyBranches(t *testing.T) {
	for _, r := range []rune{0x85, 0x2029, 0x2066} {
		got := body(`{"m":"a` + string(r) + `b"}`)
		assert.Equal(t, fmt.Sprintf(`{"m":"a\u%04xb"}`, r), got)
	}
	// Text that is not JSON gets the ordinary escaping.
	in := "not json \\ a\nb"
	assert.Equal(t, escape(in, ""), body(in))
}
