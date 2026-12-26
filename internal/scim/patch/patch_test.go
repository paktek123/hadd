// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package patch

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func body(ops string) []byte {
	return []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`)
}

func TestActive(t *testing.T) {
	for ops, want := range map[string]bool{
		`{"op":"replace","path":"active","value":false}`:                                               false,
		`{"op":"Replace","path":"active","value":"False"}`:                                             false,
		`{"op":"replace","value":{"active":true}}`:                                                     true,
		`{"op":"add","path":"Active","value":"TRUE"}`:                                                  true,
		`{"op":"replace","path":"active","value":true},{"op":"replace","path":"active","value":false}`: false,
	} {
		got, err := Active(body(ops))
		require.NoError(t, err, ops)
		assert.Equal(t, want, got, ops)
	}
	for _, ops := range []string{
		``,
		`{"op":"remove","path":"active"}`,
		`{"op":"replace","path":"userName","value":"x"}`,
		`{"op":"replace","value":{"active":false,"userName":"x"}}`,
		`{"op":"replace","value":{"userName":"x"}}`,
		`{"op":"replace","path":"active","value":0}`,
		`{"op":"replace","path":"active","value":null}`,
		`{"op":"replace","path":"active","value":false},{"op":"replace","path":"title","value":"x"}`,
	} {
		_, err := Active(body(ops))
		assert.ErrorIs(t, err, ErrUnsupported, ops)
	}
	for _, b := range []string{"", "{}", `{"Operations":[{"op":"replace","path":"active","value":false}]}`} {
		_, err := Active([]byte(b))
		assert.ErrorIs(t, err, ErrUnsupported, b)
	}
}
