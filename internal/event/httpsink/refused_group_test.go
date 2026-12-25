// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package httpsink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/paktek123/hadd/internal/event/sinkqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One refused request of a split batch does not stop the others.
func TestSend_RefusedRequestDoesNotAbandonTheRest(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}))
	defer srv.Close()
	s, err := New(loopbackCfg(t, srv, FormatJSON))
	require.NoError(t, err)

	entry := []byte(`"` + strings.Repeat("a", MaxBodyBytes/3) + `"`)
	err = s.Send(context.Background(), [][]byte{entry, entry, entry, entry, entry})
	assert.ErrorIs(t, err, sinkqueue.ErrPermanent)
	assert.EqualValues(t, 3, requests.Load())
}
