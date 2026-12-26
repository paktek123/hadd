// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttemptContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		ctx  context.Context
		n    int
		want time.Duration
	}{
		{ctx, 3, 20 * time.Second},
		{ctx, 1, time.Minute},
		{context.Background(), 2, 5 * time.Second},
	} {
		a, c := attemptContext(tc.ctx, 10*time.Second, tc.n)
		d, ok := a.Deadline()
		assert.True(t, ok)
		assert.InDelta(t, tc.want, time.Until(d), float64(time.Second))
		c()
	}
}

// The first address drops packets (its attempt ends only with its context), the
// second answers: the dial must reach the second one inside the timeout.
func TestDialContext_FailsOverFromSilentAddress(t *testing.T) {
	want, other := net.Pipe()
	defer want.Close()
	defer other.Close()
	d := &Dialer{
		Resolver: twoAddresses{},
		Timeout:  time.Second,
		dial: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address == "8.8.8.8:443" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return want, ctx.Err()
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := d.DialContext(ctx, "tcp", "two.example:443")
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

type twoAddresses struct{}

func (twoAddresses) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")}, nil
}
