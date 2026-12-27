// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"testing"

	"github.com/hashicorp/eventlogger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The alias of a request survives composing the gated parts of an audit event.
func TestComposeFromKeepsTheAlias(t *testing.T) {
	part := func(r *Request) *eventlogger.Event {
		return &eventlogger.Event{Payload: &audit{Id: "e_1", Version: auditVersion, Type: string(ApiRequest), Request: r}}
	}
	_, got, err := (&audit{}).ComposeFrom([]*eventlogger.Event{
		part(&Request{AliasId: "alt_1234567890", AliasValue: "prod-db"}),
		part(&Request{Endpoint: "/v1/targets/x"}),
	})
	require.NoError(t, err)
	a, ok := got.(audit)
	require.True(t, ok)
	assert.Equal(t, "alt_1234567890", a.Request.AliasId)
	assert.Equal(t, "prod-db", a.Request.AliasValue)
}
