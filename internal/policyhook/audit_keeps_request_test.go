// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package policyhook

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decision event must not replace the API request's own audit record.
func TestAuditEmitterKeepsOriginalRequest(t *testing.T) {
	c := event.TestEventerConfig(t, "TestAuditEmitterKeepsOriginalRequest", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	e, err := event.NewEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestAuditEmitterKeepsOriginalRequest", c.EventerConfig)
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	info := event.TestRequestInfo(t)
	ctx, err = event.NewRequestInfoContext(ctx, info)
	require.NoError(t, err)

	require.NoError(t, event.WriteAudit(ctx, "api.request", event.WithRequest(&event.Request{Operation: "original-operation"})))
	require.NoError(t, AuditEmitter{}.Emit(ctx, Event{RequestID: "r1", AuthorizerID: "opa", Decision: Allow, Reason: ReasonAllow}))
	require.NoError(t, event.WriteAudit(ctx, "api.response", event.WithResponse(&event.Response{StatusCode: 200}), event.WithFlush()))

	b, err := os.ReadFile(c.AllEvents.Name())
	require.NoError(t, err)
	assert.Contains(t, string(b), "original-operation")
	assert.Contains(t, string(b), "authorize-session/allow/allow")
}
