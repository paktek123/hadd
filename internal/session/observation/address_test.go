// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidWebAddress(t *testing.T) {
	for _, s := range []string{"worker.example.com:9203", "10.0.0.1:443", "[::1]:9203"} {
		assert.True(t, ValidWebAddress(s), s)
	}
	for _, s := range []string{
		"", "worker", "worker:", ":9203", "worker:0", "worker:65536", "worker:09", "worker:http",
		"https://worker:9203", "worker:9203/path", "user@worker:9203", "wor ker:9203",
		"worker;x:9203", "*.example.com:9203", "[host:x]:9203", strings.Repeat("a", 260) + ":1",
	} {
		assert.False(t, ValidWebAddress(s), s)
	}
}
