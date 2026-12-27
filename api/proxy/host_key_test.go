// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package proxy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestPinHostKeyRefusesMissingKey(t *testing.T) {
	called := false
	p := &ClientProxy{hostKeyCallback: func(string) error { called = true; return errors.New("x") }}
	// A message without the field stands for an old worker or sdk.
	assert.ErrorContains(t, p.pinHostKey(wrapperspb.String("k")), "no ssh host key")
	assert.False(t, called)
}
