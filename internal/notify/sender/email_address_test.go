// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// An address the message builder refuses must be refused at load.
func TestEmailConfigRefusesUnsendableControllerAddress(t *testing.T) {
	for _, addr := range []string{
		"https://hadd.example.com/#/", "https://hadd.example.com/#", "https://hadd.example.com/?q=1",
		"https://hadd.example.com/?", "https://hadd.example.com/a b",
	} {
		c := validEmail()
		c.ControllerAddr = addr
		err := c.Validate()
		if assert.Error(t, err, addr) {
			assert.Contains(t, err.Error(), "controller address", addr)
			assert.False(t, strings.Contains(err.Error(), addr))
		}
	}
}
