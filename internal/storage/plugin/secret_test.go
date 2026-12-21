// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBucketSecretRedacted(t *testing.T) {
	const canary = "canary-secret-value"
	s := NewBucketSecret([]byte(canary))
	for _, out := range []string{
		s.String(), s.GoString(),
		fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), fmt.Sprintf("%s", s),
		fmt.Sprintf("%v", &s), fmt.Sprintf("%+v", struct{ S BucketSecret }{s}),
	} {
		assert.NotContains(t, out, canary)
	}
	j, err := json.Marshal(map[string]any{"s": s})
	require.NoError(t, err)
	assert.NotContains(t, string(j), canary)
	assert.Equal(t, []byte(canary), s.Bytes())
	assert.False(t, s.IsEmpty())
}

func TestBucketSecretCopiesAndReleases(t *testing.T) {
	in := []byte("abc")
	s := NewBucketSecret(in)
	in[0] = 'x'
	assert.Equal(t, []byte("abc"), s.Bytes())
	got := s.Bytes()
	got[0] = 'y'
	assert.Equal(t, []byte("abc"), s.Bytes())
	s.Release()
	assert.Equal(t, []byte{0, 0, 0}, s.Bytes())
	assert.True(t, BucketSecret{}.IsEmpty())
	assert.Nil(t, BucketSecret{}.Bytes())
}
