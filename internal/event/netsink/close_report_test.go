// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"context"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/event/sinkqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An entry that cannot be framed never reaches the queue. Close must still
// report it, or the loss is silent at shutdown.
func TestCloseReportsUnframedEntries(t *testing.T) {
	s, err := NewSyslog(&event.SyslogSinkTypeConfig{
		Network:           event.SyslogNetworkUDP,
		Address:           "127.0.0.1:514",
		InsecurePlaintext: true,
		AllowPrivateCIDRs: []string{"127.0.0.0/8"},
	}, Deps{})
	require.NoError(t, err)
	_, err = s.Write([]byte(strings.Repeat("a", 4096))) // over the datagram limit
	require.NoError(t, err)
	require.EqualValues(t, 1, s.Dropped())

	for range 2 { // FlushNodes may close a sink more than once
		err = s.Close(context.Background())
		require.ErrorIs(t, err, sinkqueue.ErrDropped)
		assert.Contains(t, err.Error(), ": 1")
		assert.NotContains(t, err.Error(), "127.0.0.1")
	}
}
