// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimresponse

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWrite(t *testing.T) {
	w := httptest.NewRecorder()
	WriteError(w, 409, "uniqueness", "userName is taken")
	assert.Equal(t, 409, w.Code)
	assert.Equal(t, ContentType, w.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"schemas":["`+errorSchema+`"],"status":"409","scimType":"uniqueness","detail":"userName is taken"}`, w.Body.String())

	w = httptest.NewRecorder()
	WriteList[string](w, nil, 0, 1)
	assert.JSONEq(t, `{"schemas":["`+listSchema+`"],"totalResults":0,"startIndex":1,"itemsPerPage":0,"Resources":[]}`, w.Body.String())

	w = httptest.NewRecorder()
	WriteList(w, []func(){func() {}}, 1, 1)
	assert.Equal(t, 500, w.Code)
}

func TestPaging(t *testing.T) {
	for in, want := range map[[2]string][2]int{
		{"", ""}: {1, 100}, {"0", "-1"}: {1, 0}, {"5", "1000"}: {5, MaxCount}, {"-3", "7"}: {1, 7},
	} {
		s, n, err := Paging(in[0], in[1])
		require.NoError(t, err)
		assert.Equal(t, want, [2]int{s, n}, in)
	}
	for _, bad := range [][2]string{{"x", ""}, {"", "1.5"}} {
		_, _, err := Paging(bad[0], bad[1])
		assert.ErrorIs(t, err, ErrPaging)
	}
}
