// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRejected(t *testing.T) {
	for reply, want := range map[string]bool{
		``:                      false,
		`{}`:                    false,
		`not json`:              false,
		`{"partialSuccess":{}}`: false,
		`{"partialSuccess":{"rejectedLogRecords":"0"}}`:                    false,
		`{"partialSuccess":{"rejectedLogRecords":"3","errorMessage":"x"}}`: true,
		`{"partialSuccess":{"rejectedLogRecords":3}}`:                      true,
	} {
		assert.Equal(t, want, rejected([]byte(reply)), reply)
	}
}
