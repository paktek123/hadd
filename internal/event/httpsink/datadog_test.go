// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package httpsink

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/event/sinkqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSend_Datadog(t *testing.T) {
	var sizes []int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		assert.Equal(t, fakeToken, r.Header.Get("DD-API-KEY"))
		assert.Empty(t, r.Header.Get("Authorization"))
		assert.LessOrEqual(t, len(b), DatadogMaxBodyBytes)
		var got []any
		assert.NoError(t, json.Unmarshal(b, &got))
		sizes = append(sizes, len(got))
	}))
	defer srv.Close()
	s, err := New(loopbackCfg(t, srv, FormatDatadog))
	require.NoError(t, err)

	batch := make([][]byte, DatadogMaxEntries+1)
	for i := range batch {
		batch[i] = []byte(`{"a":1}`)
	}
	require.NoError(t, s.Send(context.Background(), batch))
	assert.Equal(t, []int{DatadogMaxEntries, 1}, sizes)

	sizes = nil
	large := []byte(`"` + strings.Repeat("a", DatadogMaxBodyBytes/2) + `"`)
	require.NoError(t, s.Send(context.Background(), [][]byte{large, large}))
	assert.Equal(t, []int{1, 1}, sizes)

	// An entry over the request limit can never be sent; the rest still goes.
	sizes = nil
	huge := []byte(`"` + strings.Repeat("a", DatadogMaxBodyBytes) + `"`)
	err = s.Send(context.Background(), [][]byte{huge, []byte(`{}`)})
	assert.ErrorIs(t, err, sinkqueue.ErrPermanent)
	assert.Equal(t, []int{1}, sizes)
}
