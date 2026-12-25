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
	"sync"
	"testing"

	"github.com/paktek123/hadd/internal/event/sinkqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A batch over the body limit is sent in several requests, and one entry that
// can never be sent does not take the rest with it.
func TestSend_SplitsLargeBatches(t *testing.T) {
	var mu sync.Mutex
	var requests, entries int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var got []string
		assert.LessOrEqual(t, len(b), MaxBodyBytes)
		assert.NoError(t, json.Unmarshal(b, &got))
		mu.Lock()
		defer mu.Unlock()
		requests++
		entries += len(got)
	}))
	defer srv.Close()
	s, err := New(loopbackCfg(t, srv, FormatJSON))
	require.NoError(t, err)

	entry := []byte(`"` + strings.Repeat("a", MaxBodyBytes/3) + `"`)
	require.NoError(t, s.Send(context.Background(), [][]byte{entry, entry, entry, entry, entry}))
	assert.Equal(t, 3, requests)
	assert.Equal(t, 5, entries)

	err = s.Send(context.Background(), [][]byte{[]byte(`"ok"`), []byte("not json"), []byte(`"ok"`)})
	assert.ErrorIs(t, err, sinkqueue.ErrPermanent)
	assert.ErrorIs(t, err, ErrDelivery)
	assert.Equal(t, 7, entries)
}
