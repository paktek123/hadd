// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A port that can never connect is refused at load, not found out by losing
// events.
func TestSyslogSinkPort(t *testing.T) {
	for port, ok := range map[string]bool{"6514": true, "65535": true, "0": false, "65140000": false, "65l4": false} {
		c := &SyslogSinkTypeConfig{Address: "logs.example.com:" + port}
		err := c.Validate()
		if ok {
			assert.NoError(t, err, port)
		} else {
			assert.ErrorContains(t, err, "port", port)
		}
	}
}
