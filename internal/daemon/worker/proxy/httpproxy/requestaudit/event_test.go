// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package requestaudit

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testContext returns a context whose eventer writes audit events to the file
// it also returns.
func testContext(t *testing.T, auditEnabled bool) (context.Context, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "events")
	e, err := event.NewEventer(hclog.NewNullLogger(), new(sync.Mutex), "test", event.EventerConfig{
		AuditEnabled: auditEnabled,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: dir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	})
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	return ctx, filepath.Join(dir, "events.log")
}

func testRecord(t *testing.T) Record {
	t.Helper()
	req := httptest.NewRequest("GET", "/login/secret-value?q=secret-value", nil)
	r, err := New("s_1234567890", "sc_1234567890", req, 201, 3, 4)
	require.NoError(t, err)
	return r
}

func TestWrite(t *testing.T) {
	ctx, file := testContext(t, true)
	require.NoError(t, Check(ctx))
	require.NoError(t, Write(ctx, testRecord(t)))

	got, err := os.ReadFile(file)
	require.NoError(t, err)
	// The fields survive the audit filter.
	for _, want := range []string{
		"http-request", "s_1234567890", "sc_1234567890", `"method":"GET"`,
		`"path_prefix":"/login"`, `"status":201`,
	} {
		assert.Contains(t, string(got), want)
	}
	assert.NotContains(t, string(got), "secret-value")
}

func TestWrite_Disabled(t *testing.T) {
	ctx, file := testContext(t, false)
	assert.ErrorIs(t, Check(ctx), ErrAuditDisabled)
	assert.ErrorIs(t, Write(ctx, testRecord(t)), ErrAuditDisabled)
	_, err := os.Stat(file)
	assert.True(t, os.IsNotExist(err))
}

func TestWrite_Fails(t *testing.T) {
	ctx, file := testContext(t, true)
	dir := filepath.Dir(file)
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.WriteFile(dir, nil, 0o600))
	assert.ErrorIs(t, Write(ctx, testRecord(t)), errWrite)
}
