// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

type countingScratch struct {
	RecordingScratch
	discards int
}

func (c *countingScratch) Discard(string) error { c.discards++; return nil }

// A session that is never dialled releases its reservation exactly once, and
// cannot be dialled afterwards.
func TestFinalizingUpstreamAbandon(t *testing.T) {
	sc := &countingScratch{}
	u := &finalizingUpstream{f: &recordingFactory{deps: RecordingFactoryDeps{Scratch: sc}}, sessionId: "s_1234567890"}
	u.abandon()
	u.abandon()
	assert.Equal(t, 1, sc.discards)
	_, err := u.Dial(context.Background())
	assert.Error(t, err)
}
