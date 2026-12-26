// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRepeatedSinkBlockIsRefused(t *testing.T) {
	for name, sink := range map[string]string{
		"syslog block": `type = "syslog"
			syslog {
				address = "a.example:1"
				allow_private_cidrs = ["10.0.0.0/8"]
			}
			syslog {
				address = "b.example:2"
			}`,
		"otlp headers": `type = "otlp"
			otlp {
				url = "https://a.example"
				headers {
					x-a = "1"
				}
				headers {
					x-b = "2"
				}
			}`,
	} {
		_, err := Parse("events {\n sink {\n name = \"s\"\n event_types = [\"audit\"]\n " + sink + "\n }\n}")
		if assert.Error(t, err, name) {
			assert.Contains(t, err.Error(), "only once", name)
		}
	}
}
