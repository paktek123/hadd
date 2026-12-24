// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/event/otlpjson"
	"github.com/paktek123/hadd/internal/event/sinkqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func entryOfSize(n int) []byte { return []byte(`{"d":"` + strings.Repeat("x", n) + `"}`) }

func TestSend_LargeEntries(t *testing.T) {
	srv, seen := collector(t, http.StatusOK)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)

	// A 9 KiB event used to fail the whole batch.
	require.NoError(t, s.Send(context.Background(), [][]byte{entryOfSize(9 << 10), entryOfSize(1)}))
	require.Len(t, seen(), 1)

	// A batch over the limit is split.
	require.NoError(t, s.Send(context.Background(), [][]byte{entryOfSize(300 << 10), entryOfSize(300 << 10)}))
	require.Len(t, seen(), 3)

	// One entry over the limit does not take the others with it.
	err = s.Send(context.Background(), [][]byte{entryOfSize(otlpjson.MaxBodyBytes), []byte(`{"d":"kept"}`)})
	assert.ErrorIs(t, err, sinkqueue.ErrPermanent)
	require.Len(t, seen(), 4)
	assert.Contains(t, seen()[3].body, "kept")
}
