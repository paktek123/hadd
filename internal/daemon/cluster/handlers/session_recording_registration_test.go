// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	"testing"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/registration"
	"github.com/hashicorp/nodeenrollment/rotation"
	nodeefile "github.com/hashicorp/nodeenrollment/storage/file"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// directUpstream calls the controller's service as a relaying worker would.
type directUpstream struct {
	s pbs.UpstreamMessageServiceServer
}

func (d directUpstream) UpstreamMessage(ctx context.Context, req *pbs.UpstreamMessageRequest, _ ...grpc.CallOption) (*pbs.UpstreamMessageResponse, error) {
	return d.s.UpstreamMessage(ctx, req)
}

// reflectingUpstream is a relay that does not call the controller.
type reflectingUpstream struct{}

func (reflectingUpstream) UpstreamMessage(_ context.Context, req *pbs.UpstreamMessageRequest, _ ...grpc.CallOption) (*pbs.UpstreamMessageResponse, error) {
	return &pbs.UpstreamMessageResponse{Message: &pbs.UpstreamMessageResponse_Ct{Ct: req.GetCt()}}, nil
}

func TestRecordingRegistration(t *testing.T) {
	// Not parallel: it registers a handler of the package.
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	kmsCache := kms.TestKms(t, conn, wrapper)
	authStorage, err := server.NewRepositoryStorage(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	_, err = rotation.RotateRootCertificates(ctx, authStorage)
	require.NoError(t, err)
	serversRepo, err := server.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)

	// enroll returns a worker, its key id and its credentials.
	enroll := func() (string, string, *types.NodeCredentials) {
		t.Helper()
		workerId := server.TestPkiWorker(t, conn, wrapper).GetPublicId()
		nodeStorage, err := nodeefile.New(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, nodeStorage.Cleanup(ctx)) })
		creds, err := types.NewNodeCredentials(ctx, nodeStorage)
		require.NoError(t, err)
		fetch, err := creds.CreateFetchNodeCredentialsRequest(ctx)
		require.NoError(t, err)
		state, err := server.AttachWorkerIdToState(ctx, workerId)
		require.NoError(t, err)
		_, err = registration.AuthorizeNode(ctx, authStorage, fetch, nodeenrollment.WithState(state))
		require.NoError(t, err)
		resp, err := registration.FetchNodeCredentials(ctx, authStorage, fetch)
		require.NoError(t, err)
		creds, err = creds.HandleFetchNodeCredentialsResponse(ctx, nodeStorage, resp)
		require.NoError(t, err)
		keyId, err := nodeenrollment.KeyIdFromPkix(creds.CertificatePublicKeyPkix)
		require.NoError(t, err)
		return workerId, keyId, creds
	}
	workerId, keyId, creds := enroll()
	_, otherKeyId, otherCreds := enroll()

	// A recorded ssh session with a connection on the first worker.
	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	plg := hostplugin.TestPlugin(t, conn, "registration-test", hostplugin.WithStorageFlag(true))
	_, err = rw.DoTx(ctx, 0, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		if _, err := w.Exec(ctx, `insert into storage_plugin_storage_bucket
			(public_id, scope_id, plugin_id, bucket_name, worker_filter, secrets_hmac, storage_bucket_credential_id)
			values ('sb_register001', 'global', ?, 'bucket', '"x" in "/tags/x"', 'hmac', 'sbc_register001')`,
			[]any{plg.GetPublicId()}); err != nil {
			return err
		}
		_, err := w.Exec(ctx, `insert into storage_bucket_credential (private_id, storage_bucket_id)
			values ('sbc_register001', 'sb_register001')`, nil)
		return err
	})
	require.NoError(t, err)
	tar := ssh.TestTarget(ctx, t, conn, composed.ProjectId, "recorded",
		target.WithStorageBucketId("sb_register001"), target.WithEnableSessionRecording(true))
	composed.TargetId = tar.GetPublicId()
	target.TestTargetAddress(t, conn, tar.GetPublicId(), "127.0.0.1")
	composed.HostSetId, composed.HostId = "", ""
	sid := session.TestSession(t, conn, wrapper, composed).PublicId
	_, err = rw.Exec(ctx, `insert into session_connection (public_id, session_id, worker_id) values ('sc_1234567890', ?, ?)`,
		[]any{sid, workerId})
	require.NoError(t, err)

	controller, err := NewControllerUpstreamMessageServiceServer(ctx, authStorage)
	require.NoError(t, err)
	h, err := NewRecordingRegistrationHandler(ctx, rw, func() (*server.Repository, error) { return serversRepo, nil })
	require.NoError(t, err)
	TestRegisterHandlerFn(t, pbs.MsgType_MSG_TYPE_REGISTER_SESSION_RECORDING, h)(t)

	nonce := bytes.Repeat([]byte{7}, registrationNonceLength)
	send := func(keyId string, creds *types.NodeCredentials, sessionId string) (string, error) {
		resp, err := SendUpstreamMessage(ctx, func(context.Context) (pbs.UpstreamMessageServiceClient, error) {
			return directUpstream{controller}, nil
		}, keyId, &pbs.RegisterSessionRecordingRequest{SessionId: sessionId, Nonce: nonce}, WithKeyProducer(creds))
		if err != nil {
			return "", err
		}
		got := resp.(*pbs.RegisterSessionRecordingResponse)
		assert.Equal(t, sessionId, got.GetSessionId())
		assert.Equal(t, nonce, got.GetNonce())
		return got.GetRecordingId(), nil
	}

	// Another worker can not register, nor by claiming the first worker's key.
	_, err = send(otherKeyId, otherCreds, sid)
	assert.ErrorContains(t, err, "recording registration refused")
	_, err = send(keyId, otherCreds, sid)
	assert.ErrorContains(t, err, "error decrypting request message")

	id, err := send(keyId, creds, sid)
	require.NoError(t, err)
	assert.Regexp(t, "^sr_", id)

	// A relay that returns the request's ciphertext as the response.
	reflect := func(context.Context) (pbs.UpstreamMessageServiceClient, error) { return reflectingUpstream{}, nil }
	resp, err := SendUpstreamMessage(ctx, reflect, keyId,
		&pbs.RegisterSessionRecordingRequest{SessionId: sid, Nonce: nonce}, WithKeyProducer(creds))
	require.NoError(t, err, "the ciphertext does decrypt")
	got := resp.(*pbs.RegisterSessionRecordingResponse)
	assert.Empty(t, got.GetRecordingId())
	assert.Empty(t, got.GetSessionId())
	assert.Empty(t, got.GetNonce())

	// A request without a proper nonce is refused.
	_, err = h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), &pbs.RegisterSessionRecordingRequest{SessionId: sid})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// A request with a field the handler does not know is refused.
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 1000, protowire.VarintType), 1)
	extraRegister := &pbs.RegisterSessionRecordingRequest{SessionId: sid, Nonce: nonce}
	extraRegister.ProtoReflect().SetUnknown(unknown)
	_, err = h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), extraRegister)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// A message that did not come through decryption has no worker.
	_, err = h.Handler(ctx, &pbs.RegisterSessionRecordingRequest{SessionId: sid, Nonce: nonce})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// Completion, by the same rules of identity.
	ch, err := NewRecordingCompletionHandler(ctx, rw, func() (*server.Repository, error) { return serversRepo, nil })
	require.NoError(t, err)
	TestRegisterHandlerFn(t, pbs.MsgType_MSG_TYPE_COMPLETE_SESSION_RECORDING, ch)(t)
	complete := func(keyId string, creds *types.NodeCredentials) (string, error) {
		resp, err := SendUpstreamMessage(ctx, func(context.Context) (pbs.UpstreamMessageServiceClient, error) {
			return directUpstream{controller}, nil
		}, keyId, &pbs.CompleteSessionRecordingRequest{SessionId: sid, Nonce: nonce}, WithKeyProducer(creds))
		if err != nil {
			return "", err
		}
		got := resp.(*pbs.CompleteSessionRecordingResponse)
		assert.Equal(t, sid, got.GetSessionId())
		assert.Equal(t, nonce, got.GetNonce())
		return got.GetRecordingId(), nil
	}
	state := func() string {
		rows, err := rw.Query(ctx, "select state from recording_session where public_id = ?", []any{id})
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var got string
		require.NoError(t, rows.Scan(&got))
		return got
	}

	_, err = complete(otherKeyId, otherCreds)
	assert.ErrorContains(t, err, "recording completion refused")
	// A registration request relabelled as a completion reads as an empty one.
	registerBytes, err := proto.Marshal(&pbs.RegisterSessionRecordingRequest{SessionId: sid, Nonce: nonce})
	require.NoError(t, err)
	relabelled := &pbs.CompleteSessionRecordingRequest{}
	require.NoError(t, proto.Unmarshal(registerBytes, relabelled))
	assert.Empty(t, relabelled.GetSessionId())
	assert.Empty(t, relabelled.GetNonce())
	assert.Equal(t, "started", state())

	extraComplete := &pbs.CompleteSessionRecordingRequest{SessionId: sid, Nonce: nonce}
	extraComplete.ProtoReflect().SetUnknown(unknown)
	_, err = ch.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), extraComplete)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Equal(t, "started", state())

	// The upload is reported after the session ended, and may be reported twice.
	_, err = rw.Exec(ctx, "insert into session_state (session_id, state) values (?, 'terminated')", []any{sid})
	require.NoError(t, err)
	for range 2 {
		got, err := complete(keyId, creds)
		require.NoError(t, err)
		assert.Equal(t, id, got)
		assert.Equal(t, "available", state())
	}
}
