// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package maskingrecord_test

import (
	"context"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/recording/maskingrecord"
	"github.com/paktek123/hadd/internal/recording/registry"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDelivered(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := rw.Exec(ctx, q, args)
		require.NoError(t, err)
	}

	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	plg := hostplugin.TestPlugin(t, conn, "masking-record-test", hostplugin.WithStorageFlag(true))
	_, err := rw.DoTx(ctx, 0, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		if _, err := w.Exec(ctx, `insert into storage_plugin_storage_bucket
			(public_id, scope_id, plugin_id, bucket_name, worker_filter, secrets_hmac, storage_bucket_credential_id)
			values ('sb_registry001', 'global', ?, 'bucket', '"x" in "/tags/x"', 'hmac', 'sbc_registry001')`,
			[]any{plg.GetPublicId()}); err != nil {
			return err
		}
		_, err := w.Exec(ctx, `insert into storage_bucket_credential (private_id, storage_bucket_id)
			values ('sbc_registry001', 'sb_registry001')`, nil)
		return err
	})
	require.NoError(t, err)

	newSession := func(name string, opt ...target.Option) string {
		t.Helper()
		tar := ssh.TestTarget(ctx, t, conn, composed.ProjectId, name, opt...)
		c := composed
		c.TargetId = tar.GetPublicId()
		// The session reaches the target's own address, not a host.
		target.TestTargetAddress(t, conn, tar.GetPublicId(), "127.0.0.1")
		c.HostSetId, c.HostId = "", ""
		return session.TestSession(t, conn, wrapper, c).PublicId
	}
	connect := func(id, sessionId, workerId string) {
		exec(`insert into session_connection (public_id, session_id, worker_id) values (?, ?, ?)`, id, sessionId, workerId)
	}
	recorded := []target.Option{target.WithStorageBucketId("sb_registry001"), target.WithEnableSessionRecording(true)}

	worker := server.TestKmsWorker(t, conn, wrapper).GetPublicId()
	hashes := func(q, id string) []string {
		t.Helper()
		rows, err := rw.Query(ctx, q, []any{id})
		require.NoError(t, err)
		defer rows.Close()
		var out []string
		for rows.Next() {
			var h string
			require.NoError(t, rows.Scan(&h))
			out = append(out, h)
		}
		require.NoError(t, rows.Err())
		return out
	}
	const (
		delivered = `select set_hash from session_masking_delivery where session_id = ? order by set_hash`
		recordedQ = `select set_hash from recording_session_masking where recording_id = ? order by set_hash`
	)
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)

	sid := newSession("recorded", recorded...)
	connect("sc_1234567890", sid, worker)
	require.NoError(t, maskingrecord.Delivered(ctx, rw, sid, first))
	require.NoError(t, maskingrecord.Delivered(ctx, rw, sid, first))
	id, err := registry.Register(ctx, rw, sid, worker)
	require.NoError(t, err)
	assert.Equal(t, []string{first}, hashes(recordedQ, id))

	// What is delivered after the registration reaches the record too.
	require.NoError(t, maskingrecord.Delivered(ctx, rw, sid, second))
	require.NoError(t, maskingrecord.Delivered(ctx, rw, sid, ""))
	assert.Equal(t, []string{"", first, second}, hashes(recordedQ, id))

	off := newSession("not recorded")
	require.NoError(t, maskingrecord.Delivered(ctx, rw, off, first))
	assert.Empty(t, hashes(delivered, off))

	require.Error(t, maskingrecord.Delivered(ctx, rw, sid, "not a hash"))
	require.Error(t, maskingrecord.Delivered(ctx, rw, "", first))
	require.Error(t, maskingrecord.Delivered(ctx, nil, sid, first))

	// The record keeps its masking when the session is gone.
	exec(`delete from session where public_id = ?`, sid)
	assert.Empty(t, hashes(delivered, sid))
	assert.Equal(t, []string{"", first, second}, hashes(recordedQ, id))
}
