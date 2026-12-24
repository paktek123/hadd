// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOTLPSinkTypeConfig_RefusesIneffectiveHeaders(t *testing.T) {
	for _, headers := range []map[string]string{
		{"Host": "env://X"},
		{"content-type": "env://X"},
		{"Content-Length": "env://X"},
		{"Transfer-Encoding": "env://X"},
		{"Trailer": "env://X"},
		{"Connection": "env://X"},
		{"Authorization": "env://X", "authorization": "env://Y"},
	} {
		c := &OTLPSinkTypeConfig{URL: "https://collector.example.com", Headers: headers}
		assert.Error(t, c.Validate(), "%v", headers)
	}
	c := &OTLPSinkTypeConfig{URL: "https://collector.example.com", Headers: map[string]string{"Authorization": "env://X"}}
	assert.NoError(t, c.Validate())
}
