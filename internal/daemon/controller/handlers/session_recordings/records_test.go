// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session_recordings_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/session_recordings"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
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
	"google.golang.org/genproto/googleapis/api/httpbody"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestGetAndListRecordings(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }

	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	// A target may use a bucket of its own org.
	project, err := iamRepo.LookupScope(ctx, composed.ProjectId)
	require.NoError(t, err)
	org, err := iamRepo.LookupScope(ctx, project.GetParentId())
	require.NoError(t, err)
	plg := hostplugin.TestPlugin(t, conn, "records-test", hostplugin.WithStorageFlag(true))
	bucket := func(id, credId, scopeId, name string) {
		t.Helper()
		_, err := rw.DoTx(ctx, 0, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
			if _, err := w.Exec(ctx, `insert into storage_plugin_storage_bucket
				(public_id, scope_id, plugin_id, bucket_name, worker_filter, secrets_hmac, storage_bucket_credential_id)
				values (?, ?, ?, ?, '"x" in "/tags/x"', 'hmac', ?)`,
				[]any{id, scopeId, plg.GetPublicId(), name, credId}); err != nil {
				return err
			}
			_, err := w.Exec(ctx, `insert into storage_bucket_credential (private_id, storage_bucket_id) values (?, ?)`,
				[]any{credId, id})
			return err
		})
		require.NoError(t, err)
	}
	bucket("sb_records0001", "sbc_records0001", "global", "global bucket")
	bucket("sb_records0002", "sbc_records0002", org.GetPublicId(), "org bucket")

	worker := server.TestKmsWorker(t, conn, wrapper).GetPublicId()
	record := func(name, bucketId, connectionId string) (recordingId, sessionId string) {
		t.Helper()
		tar := ssh.TestTarget(ctx, t, conn, composed.ProjectId, name,
			target.WithStorageBucketId(bucketId), target.WithEnableSessionRecording(true))
		c := composed
		c.TargetId = tar.GetPublicId()
		target.TestTargetAddress(t, conn, tar.GetPublicId(), "127.0.0.1")
		c.HostSetId, c.HostId = "", ""
		sessionId = session.TestSession(t, conn, wrapper, c).PublicId
		_, err := rw.Exec(ctx, `insert into session_connection (public_id, session_id, worker_id) values (?, ?, ?)`,
			[]any{connectionId, sessionId, worker})
		require.NoError(t, err)
		recordingId, err = registry.Register(ctx, rw, sessionId, worker)
		require.NoError(t, err)
		return recordingId, sessionId
	}
	globalRec, globalSession := record("first", "sb_records0001", "sc_1000000001")
	orgRec, _ := record("second", "sb_records0002", "sc_1000000002")

	srv, err := session_recordings.NewServiceFn(ctx,
		func() (*records.Repository, error) { return records.NewRepository(ctx, rw, rw) },
		iamRepoFn, nil, new(atomic.Int64), kmsCache, 0, nil, session_recordings.Storage{})
	require.NoError(t, err)

	// caller returns the context of a user with grant in roleScope.
	caller := func(roleScope, grantScope, grant string) context.Context {
		t.Helper()
		at := authtoken.TestAuthToken(t, conn, kmsCache, "global")
		if grant != "" {
			role := iam.TestRole(t, conn, roleScope, iam.WithGrantScopeIds([]string{grantScope}))
			iam.TestRoleGrant(t, conn, role.GetPublicId(), grant)
			iam.TestUserRole(t, conn, role.GetPublicId(), at.GetIamUserId())
		}
		return auth.TestAuthContextFromToken(t, conn, wrapper, at, iamRepo)
	}
	admin := caller("global", "global", "ids=*;type=session-recording;actions=*")
	// Grants reach the org scope and the global scope separately.
	orgOnly := caller("global", org.GetPublicId(), "ids=*;type=session-recording;actions=list,read")
	nobody := caller("global", "global", "")

	get := func(ctx context.Context, id string) (*pbs.GetSessionRecordingResponse, error) {
		return srv.GetSessionRecording(ctx, &pbs.GetSessionRecordingRequest{Id: id})
	}
	got, err := get(admin, globalRec)
	require.NoError(t, err)
	item := got.GetItem()
	assert.Equal(t, globalRec, item.GetId())
	assert.Equal(t, globalSession, item.GetSessionId())
	assert.Equal(t, "global", item.GetScope().GetId())
	assert.Equal(t, "sb_records0001", item.GetStorageBucketId())
	assert.Equal(t, "ssh", item.GetType())
	assert.Equal(t, "started", item.GetState())
	assert.Equal(t, "first", item.GetCreateTimeValues().GetTarget().GetName())
	assert.Equal(t, composed.UserId, item.GetCreateTimeValues().GetUser().GetId())
	// Only the actions the service implements are offered.
	assert.ElementsMatch(t, []string{"no-op", "read", "download"}, item.GetAuthorizedActions())

	// Only a recording of an ssh target can be downloaded.
	repo, err := records.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	isSsh, err := repo.IsSshRecording(ctx, globalRec)
	require.NoError(t, err)
	assert.True(t, isSsh)

	bySession, err := get(admin, globalSession)
	require.NoError(t, err)
	assert.Equal(t, globalRec, bySession.GetItem().GetId())

	// No value means the masking is unknown, and an empty one that there was
	// no rule set.
	assert.Empty(t, item.GetMaskingRuleSetHashes())
	hash := strings.Repeat("a", 64)
	for _, row := range [][]any{{globalRec, hash}, {globalRec, ""}, {orgRec, ""}} {
		_, err = rw.Exec(ctx, `insert into recording_session_masking (recording_id, set_hash) values (?, ?)`, row)
		require.NoError(t, err)
	}
	for id, want := range map[string][]string{globalRec: {"", hash}, orgRec: {""}} {
		// Each recording is read by the caller granted on its bucket's scope.
		ctx := admin
		if id == orgRec {
			ctx = orgOnly
		}
		masked, err := get(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, want, masked.GetItem().GetMaskingRuleSetHashes())
	}

	_, err = get(orgOnly, orgRec)
	require.NoError(t, err)
	_, err = get(orgOnly, globalRec)
	assert.ErrorIs(t, err, handlers.ForbiddenError())
	_, err = get(orgOnly, globalSession)
	assert.ErrorIs(t, err, handlers.ForbiddenError())
	_, err = get(nobody, orgRec)
	assert.ErrorIs(t, err, handlers.ForbiddenError())
	_, err = get(admin, "sr_doesnotexist")
	assert.ErrorIs(t, err, handlers.NotFoundError())
	_, err = get(admin, "sb_records0001")
	assert.Error(t, err)

	list := func(ctx context.Context, req *pbs.ListSessionRecordingsRequest) (*pbs.ListSessionRecordingsResponse, []string, error) {
		resp, err := srv.ListSessionRecordings(ctx, req)
		var ids []string
		for _, i := range resp.GetItems() {
			ids = append(ids, i.GetId())
		}
		return resp, ids, err
	}
	_, ids, err := list(admin, &pbs.ListSessionRecordingsRequest{ScopeId: globals.GlobalPrefix, Recursive: true})
	require.NoError(t, err)
	assert.Equal(t, []string{globalRec}, ids, "the grant scope is global only")
	_, ids, err = list(orgOnly, &pbs.ListSessionRecordingsRequest{ScopeId: "global", Recursive: true})
	require.NoError(t, err)
	assert.Equal(t, []string{orgRec}, ids)
	_, _, err = list(orgOnly, &pbs.ListSessionRecordingsRequest{ScopeId: "global"})
	assert.ErrorIs(t, err, handlers.ForbiddenError())
	_, _, err = list(nobody, &pbs.ListSessionRecordingsRequest{ScopeId: "global", Recursive: true})
	assert.ErrorIs(t, err, handlers.ForbiddenError())
	_, _, err = list(admin, &pbs.ListSessionRecordingsRequest{ScopeId: composed.ProjectId})
	assert.Error(t, err)

	// Paging and refreshing.
	everywhere := caller("global", "global", "ids=*;type=session-recording;actions=list,read")
	role := iam.TestRole(t, conn, "global", iam.WithGrantScopeIds([]string{org.GetPublicId()}))
	iam.TestRoleGrant(t, conn, role.GetPublicId(), "ids=*;type=session-recording;actions=list,no-op")
	iam.TestUserRole(t, conn, role.GetPublicId(), globals.AnyAuthenticatedUserId)
	req := &pbs.ListSessionRecordingsRequest{ScopeId: "global", Recursive: true, PageSize: 1}
	first, ids, err := list(everywhere, req)
	require.NoError(t, err)
	assert.Equal(t, []string{orgRec}, ids, "newest first")
	assert.Equal(t, "delta", first.GetResponseType())
	req.ListToken = first.GetListToken()
	second, ids, err := list(everywhere, req)
	require.NoError(t, err)
	assert.Equal(t, []string{globalRec}, ids)
	assert.Equal(t, "complete", second.GetResponseType())

	_, err = rw.Exec(ctx, `update recording_session set start_time = now() where public_id = ?`, []any{globalRec})
	require.NoError(t, err)
	req.ListToken, req.PageSize = second.GetListToken(), 10
	third, ids, err := list(everywhere, req)
	require.NoError(t, err)
	assert.Equal(t, "updated_time", third.GetSortBy())
	assert.Contains(t, ids, globalRec)

	// Last, as it breaks the record: one of another kind of target.
	for _, q := range []string{
		"alter table recording_session drop constraint if exists target_ssh_hst_fk, drop constraint if exists target_history_base_fk",
		"update recording_session set target_hst_id = 'not_an_ssh_target' where public_id = '" + globalRec + "'",
	} {
		_, err = rw.Exec(ctx, q, nil)
		require.NoError(t, err)
	}
	isSsh, err = repo.IsSshRecording(ctx, globalRec)
	require.NoError(t, err)
	assert.False(t, isSsh)

	rdpTarget := rdp.TestTarget(ctx, t, conn, composed.ProjectId, "rdp recorded",
		target.WithStorageBucketId("sb_records0001"), target.WithEnableSessionRecording(true))
	composed.TargetId = rdpTarget.GetPublicId()
	target.TestTargetAddress(t, conn, rdpTarget.GetPublicId(), "127.0.0.1")
	composed.HostSetId, composed.HostId = "", ""
	rdpSession := session.TestSession(t, conn, wrapper, composed).PublicId
	_, err = rw.Exec(ctx, `insert into session_connection (public_id, session_id, worker_id) values ('sc_1000000009', ?, ?)`,
		[]any{rdpSession, worker})
	require.NoError(t, err)
	rdpRec, err := registry.Register(ctx, rw, rdpSession, worker)
	require.NoError(t, err)

	// The recording of an rdp target needs download-rdp, which neither a
	// wildcard nor download covers.
	sshOnly := caller("global", "global", "ids=*;type=session-recording;actions=read,download")
	rdpReader := caller("global", "global", "ids=*;type=session-recording;actions=download-rdp")
	download := func(ctx context.Context, id string) *downloadStream {
		t.Helper()
		out := &downloadStream{ctx: ctx}
		require.NoError(t, srv.(session_recordings.Service).Download(&pbs.DownloadRequest{Id: id}, out))
		return out
	}
	for name, ctx := range map[string]context.Context{"wildcard": admin, "ssh download": sshOnly, "nothing": nobody} {
		assert.Equal(t, "403", download(ctx, rdpRec).status(), name)
	}
	assert.Equal(t, "400", download(rdpReader, rdpRec).status())
	// The request is allowed, and the recording has not been uploaded.
	assert.Contains(t, download(rdpReader, rdpRec).body(), "has not been uploaded and verified")
	// authorized_actions says who may download it.
	rdpViewer := caller("global", "global", "ids=*;type=session-recording;actions=read,download-rdp")
	for name, c := range map[string]struct {
		ctx  context.Context
		want []string
	}{
		"wildcard":     {admin, []string{"no-op", "read"}},
		"ssh download": {sshOnly, []string{"read"}},
		"download-rdp": {rdpViewer, []string{"read", "download-rdp"}},
	} {
		seen, err := get(c.ctx, rdpRec)
		require.NoError(t, err, name)
		assert.ElementsMatch(t, c.want, seen.GetItem().GetAuthorizedActions(), name)
	}
	// download-rdp is not the download of an ssh recording.
	orgRdpReader := caller("global", org.GetPublicId(), "ids=*;type=session-recording;actions=download-rdp")
	assert.Equal(t, "403", download(orgRdpReader, orgRec).status())
}

// downloadStream collects what a download sends.
type downloadStream struct {
	grpc.ServerStream
	ctx    context.Context
	header metadata.MD
	data   []byte
}

func (d *downloadStream) Context() context.Context { return d.ctx }

func (d *downloadStream) SetHeader(md metadata.MD) error {
	d.header = metadata.Join(d.header, md)
	return nil
}

func (d *downloadStream) Send(b *httpbody.HttpBody) error {
	d.data = append(d.data, b.GetData()...)
	return nil
}

func (d *downloadStream) status() string {
	return strings.Join(d.header.Get(handlers.StatusCodeHeader), ",")
}

func (d *downloadStream) body() string { return string(d.data) }
