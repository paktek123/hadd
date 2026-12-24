// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSinkConfig_Validate_NetworkSinksRefuseTextFormat(t *testing.T) {
	for _, c := range []SinkConfig{
		{Name: "h", Type: HTTPSink, Format: TextHclogSinkFormat, EventTypes: []Type{AuditType}, HTTPConfig: &HTTPSinkTypeConfig{URL: "https://logs.example.com", Token: "env://TOKEN", Format: "hec"}},
		{Name: "o", Type: OTLPSink, Format: TextHclogSinkFormat, EventTypes: []Type{AuditType}, OTLPConfig: &OTLPSinkTypeConfig{URL: "https://otel.example.com"}},
	} {
		err := c.Validate()
		assert.ErrorIs(t, err, ErrInvalidParameter)
		assert.ErrorContains(t, err, "need a JSON format")

		// The same sink with a JSON format is accepted.
		c.Format = JSONSinkFormat
		// (This package registers no network transport, so Validate may
		// still refuse for that reason.)
		if err := c.Validate(); err != nil {
			assert.NotContains(t, err.Error(), "need a JSON format")
		}
	}
}
