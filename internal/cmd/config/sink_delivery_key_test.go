// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A sink has no delivery_guarantee key of its own, so one written outside the
// network block would be ignored: the operator would believe it is enforced.
func TestParse_NetworkSinkTopLevelDeliveryGuarantee(t *testing.T) {
	for block, sink := range map[string]string{
		"http": `type = "http"
http { url = "https://siem.example.com/x"
 token = "env://T"
 format = "hec" }`,
		"syslog": `type = "syslog"
syslog { address = "logs.example.com:6514" }`,
		"otlp": `type = "otlp"
otlp { url = "https://collector.example.com" }`,
	} {
		t.Run(block, func(t *testing.T) {
			_, err := Parse(eventsHCL(`delivery_guarantee = "enforced"
` + sink))
			require.Error(t, err)
			assert.Contains(t, err.Error(), `sink "`+block+`": delivery_guarantee must be set inside the "`+block+`" block`)
		})
	}
}
