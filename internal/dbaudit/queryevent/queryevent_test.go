// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package queryevent

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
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

func record(t *testing.T) queryaudit.Record {
	t.Helper()
	r, err := queryaudit.New("s_1234567890", "sc_1234567890", queryaudit.Postgres, queryaudit.CommandQuery, "select 'secret-value'", "42601")
	require.NoError(t, err)
	return r
}

func TestAuditor(t *testing.T) {
	ctx, file := testContext(t, true)
	require.NoError(t, Check(ctx, false))
	write := Auditor(false)
	require.NoError(t, write(ctx, record(t)))
	require.NoError(t, write(ctx, record(t)))

	got, err := os.ReadFile(file)
	require.NoError(t, err)
	// The fields survive the audit filter and no statement text is there.
	for _, want := range []string{
		"database-query", "s_1234567890", "sc_1234567890", `"protocol":"postgres"`,
		`"command":"query"`, `"statement_verb":"select"`, `"statement_bytes":21`,
		`"outcome":"error"`, `"error_code":"42601"`,
	} {
		assert.Contains(t, string(got), want)
	}
	assert.NotContains(t, string(got), "secret-value")
}

func TestAuditor_Disabled(t *testing.T) {
	ctx, file := testContext(t, false)
	assert.ErrorIs(t, Check(ctx, false), ErrAuditDisabled)
	assert.ErrorIs(t, Auditor(false)(ctx, record(t)), ErrAuditDisabled)

	require.NoError(t, Check(ctx, true))
	require.NoError(t, Auditor(true)(ctx, record(t)))
	_, err := os.Stat(file)
	assert.True(t, os.IsNotExist(err))
}

// With auditing on, a failed write is an error whatever the setting.
func TestAuditor_WriteFails(t *testing.T) {
	for _, allowUnaudited := range []bool{false, true} {
		ctx, file := testContext(t, true)
		dir := filepath.Dir(file)
		require.NoError(t, os.RemoveAll(dir))
		require.NoError(t, os.WriteFile(dir, nil, 0o600))
		assert.ErrorIs(t, Auditor(allowUnaudited)(ctx, record(t)), errWrite)
	}
}

func TestNoEventer(t *testing.T) {
	require.Nil(t, event.SysEventer())
	ctx := context.Background()
	assert.ErrorIs(t, Check(ctx, true), errNoEventer)
	assert.ErrorIs(t, Auditor(true)(ctx, record(t)), errNoEventer)
}
