// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package registry_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/recording/records"
	"github.com/paktek123/hadd/internal/recording/registry"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/rdp"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegister(t *testing.T) {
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
	plg := hostplugin.TestPlugin(t, conn, "registry-test", hostplugin.WithStorageFlag(true))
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

	makeTarget := ssh.TestTarget
	newSession := func(name string, opt ...target.Option) string {
		t.Helper()
		tar := makeTarget(ctx, t, conn, composed.ProjectId, name, opt...)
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

	sid := newSession("recorded", recorded...)
	worker := server.TestKmsWorker(t, conn, wrapper).GetPublicId()
	other := server.TestKmsWorker(t, conn, wrapper).GetPublicId()
	refused := func(sessionId, workerId string) {
		t.Helper()
		id, err := registry.Register(ctx, rw, sessionId, workerId)
		assert.ErrorContains(t, err, "refused")
		assert.Empty(t, id)
	}
	refused(sid, worker) // no connection yet
	connect("sc_1234567890", sid, worker)
	refused(sid, other)
	refused("s_doesnotexist", worker)

	id, err := registry.Register(ctx, rw, sid, worker)
	require.NoError(t, err)
	assert.Regexp(t, "^sr_", id)
	again, err := registry.Register(ctx, rw, sid, worker)
	require.NoError(t, err)
	assert.Equal(t, id, again)
	refused(sid, other)

	rows, err := rw.Query(ctx, `select storage_bucket_id, state, target_org_id is not null from recording_session where session_id = ?`, []any{sid})
	require.NoError(t, err)
	defer rows.Close()
	require.True(t, rows.Next())
	var bucket, state string
	var hasOrg bool
	require.NoError(t, rows.Scan(&bucket, &state, &hasOrg))
	assert.Equal(t, "sb_registry001", bucket)
	assert.Equal(t, "started", state)
	assert.True(t, hasOrg)

	// A second worker on the session closes it to everyone.
	connect("sc_2234567890", sid, other)
	refused(sid, worker)
	refused(sid, other)

	off := newSession("not recorded")
	connect("sc_3234567890", off, worker)
	refused(off, worker)

	_, err = registry.Register(ctx, rw, sid, "")
	assert.Error(t, err)

	// A canceling or terminated session is refused, whether or not it already
	// has a record.
	for i, state := range []string{"canceling", "terminated"} {
		ending := newSession(state, recorded...)
		connect(fmt.Sprintf("sc_444444444%d", i), ending, worker)
		late := newSession(state+" later", recorded...)
		connect(fmt.Sprintf("sc_555555555%d", i), late, worker)
		_, err := registry.Register(ctx, rw, late, worker)
		require.NoError(t, err)
		for _, id := range []string{ending, late} {
			exec(`insert into session_state (session_id, state) values (?, ?)`, id, state)
			refused(id, worker)
		}
	}

	// The bucket of the target changed during the session, even if it was
	// changed back: the worker may have been given another one.
	moved := newSession("moved", recorded...)
	connect("sc_6666666666", moved, worker)
	var targetId string
	rows, err = rw.Query(ctx, `select target_id from session where public_id = ?`, []any{moved})
	require.NoError(t, err)
	defer rows.Close()
	require.True(t, rows.Next())
	require.NoError(t, rows.Scan(&targetId))
	require.NoError(t, rows.Close())
	exec(`update target_ssh set enable_session_recording = false, storage_bucket_id = null where public_id = ?`, targetId)
	exec(`update target_ssh set storage_bucket_id = 'sb_registry001', enable_session_recording = true where public_id = ?`, targetId)
	refused(moved, worker)

	// An rdp target is registered and completed in the same way, and its
	// recording says which type it is of.
	makeTarget = rdp.TestTarget
	rdpSession := newSession("rdp recorded", recorded...)
	connect("sc_7777777777", rdpSession, worker)
	refused(rdpSession, other)
	rdpId, err := registry.Register(ctx, rw, rdpSession, worker)
	require.NoError(t, err)
	done, err := registry.Complete(ctx, rw, rdpSession, worker)
	require.NoError(t, err)
	assert.Equal(t, rdpId, done)
	repo, err := records.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	rec, err := repo.Lookup(ctx, rdpId)
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, "rdp", rec.Target.Type)
	assert.Equal(t, "rdp recorded", rec.Target.Name)
	rec, err = repo.Lookup(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, "ssh", rec.Target.Type)

	rdpOff := newSession("rdp not recorded")
	connect("sc_8888888888", rdpOff, worker)
	refused(rdpOff, worker)
}
