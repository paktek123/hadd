// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOneLineKeepsWordsApart(t *testing.T) {
	assert.Equal(t, "a b c d", stripControlChars(oneLine("a\r\nb\nc\td")))
}
