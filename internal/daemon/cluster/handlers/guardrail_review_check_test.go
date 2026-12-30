// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/registration"
	"github.com/hashicorp/nodeenrollment/rotation"
	nodeefile "github.com/hashicorp/nodeenrollment/storage/file"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGuardrailReviewCheck(t *testing.T) {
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

	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	sess := session.TestSession(t, conn, wrapper, composed)
	sid := sess.PublicId
	_, err = rw.Exec(ctx, `insert into session_connection (public_id, session_id, worker_id) values ('sc_1234567890', ?, ?)`,
		[]any{sid, workerId})
	require.NoError(t, err)

	controller, err := NewControllerUpstreamMessageServiceServer(ctx, authStorage)
	require.NoError(t, err)
	announced := &recordedReviews{}
	h, err := NewGuardrailReviewCheckHandler(ctx, rw, rw, func() (*server.Repository, error) { return serversRepo, nil }, kmsCache, announced)
	require.NoError(t, err)
	TestRegisterHandlerFn(t, pbs.MsgType_MSG_TYPE_CHECK_GUARDRAIL_REVIEW, h)(t)

	nonce := bytes.Repeat([]byte{7}, reviewCheckNonceLength)
	sum := sha256.Sum256([]byte("systemctl restart app"))
	var sent byte
	request := func(sessionId string) *pbs.CheckGuardrailReviewRequest {
		sent++
		nonce = bytes.Repeat([]byte{sent}, reviewCheckNonceLength)
		return &pbs.CheckGuardrailReviewRequest{SessionId: sessionId, RuleId: "restart", CommandSha256: sum[:], Command: []byte("systemctl restart app"), Nonce: nonce, SendTime: timestamppb.Now()}
	}
	send := func(keyId string, creds *types.NodeCredentials, sessionId string) (*pbs.CheckGuardrailReviewResponse, error) {
		resp, err := SendUpstreamMessage(ctx, func(context.Context) (pbs.UpstreamMessageServiceClient, error) {
			return directUpstream{controller}, nil
		}, keyId, request(sessionId), WithKeyProducer(creds))
		if err != nil {
			return nil, err
		}
		got := resp.(*pbs.CheckGuardrailReviewResponse)
		assert.Equal(t, sessionId, got.GetSessionId())
		assert.Equal(t, "restart", got.GetRuleId())
		assert.Equal(t, sum[:], got.GetCommandSha256())
		assert.Equal(t, nonce, got.GetNonce())
		return got, nil
	}

	// Neither another worker nor an unknown session gets an answer.
	_, err = send(otherKeyId, otherCreds, sid)
	assert.ErrorContains(t, err, "guardrail review check refused")
	_, err = send(keyId, creds, "s_doesnotexist")
	assert.ErrorContains(t, err, "guardrail review check refused")

	// A check for an approval only records no review.
	onlyApproved := request(sid)
	onlyApproved.ApprovedOnly = true
	got, err := h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), onlyApproved)
	require.NoError(t, err)
	assert.False(t, got.(*pbs.CheckGuardrailReviewResponse).GetApproved())
	assert.Empty(t, got.(*pbs.CheckGuardrailReviewResponse).GetReviewId())
	var recorded int
	rows, err := rw.Query(ctx, `select count(*) from guardrail_review`, nil)
	require.NoError(t, err)
	require.True(t, rows.Next())
	require.NoError(t, rows.Scan(&recorded))
	require.NoError(t, rows.Close())
	assert.Zero(t, recorded)
	blockedWithoutOnly := request(sid)
	blockedWithoutOnly.RatedBlocked = true
	_, err = h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), blockedWithoutOnly)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// The first check records a pending review, the next finds it.
	first, err := send(keyId, creds, sid)
	require.NoError(t, err)
	assert.False(t, first.GetApproved())
	assert.Regexp(t, "^grrv_", first.GetReviewId())
	again, err := send(keyId, creds, sid)
	require.NoError(t, err)
	assert.False(t, again.GetApproved())
	assert.Equal(t, first.GetReviewId(), again.GetReviewId())
	// Approvers are told once, with the review and project only.
	assert.Equal(t, [][2]string{{first.GetReviewId(), sess.ProjectId}}, announced.got)

	// The pending review keeps the command for an approver.
	commands, err := reviewdb.NewCommandStore(rw, rw, kmsCache)
	require.NoError(t, err)
	view, err := commands.Get(ctx, first.GetReviewId())
	require.NoError(t, err)
	assert.Equal(t, reviewdb.CommandView{Text: "systemctl restart app"}, view)

	// Once approved by another user it is used exactly once.
	approver := iam.TestUser(t, iamRepo, "global")
	reviews, err := reviewdb.New(rw, rw)
	require.NoError(t, err)
	require.NoError(t, reviews.Decide(ctx, first.GetReviewId(), approver.PublicId, true))
	used, err := send(keyId, creds, sid)
	require.NoError(t, err)
	assert.True(t, used.GetApproved())
	assert.Equal(t, first.GetReviewId(), used.GetReviewId())
	next, err := send(keyId, creds, sid)
	require.NoError(t, err)
	assert.False(t, next.GetApproved())
	assert.NotEqual(t, first.GetReviewId(), next.GetReviewId())
	assert.Equal(t, [][2]string{{first.GetReviewId(), sess.ProjectId}, {next.GetReviewId(), sess.ProjectId}}, announced.got)

	// A canceled session is refused, also with an approval waiting.
	require.NoError(t, reviews.Decide(ctx, next.GetReviewId(), approver.PublicId, true))
	sessionRepo, err := session.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	_, err = sessionRepo.CancelSession(ctx, sid, sess.Version)
	require.NoError(t, err)
	_, err = send(keyId, creds, sid)
	assert.ErrorContains(t, err, "guardrail review check refused")

	// A request is answered once, only while fresh, and only as this
	// controller reads it.
	refusedRequest := func(req *pbs.CheckGuardrailReviewRequest) {
		t.Helper()
		_, err := h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), req)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	live := session.TestSession(t, conn, wrapper, composed).PublicId
	_, err = rw.Exec(ctx, `insert into session_connection (public_id, session_id, worker_id) values ('sc_2234567890', ?, ?)`,
		[]any{live, workerId})
	require.NoError(t, err)
	once := request(live)
	_, err = h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), once)
	require.NoError(t, err)
	refusedRequest(once)
	// Nor does another controller on the same database answer it.
	peer, err := NewGuardrailReviewCheckHandler(ctx, rw, rw, func() (*server.Repository, error) { return serversRepo, nil }, kmsCache)
	require.NoError(t, err)
	_, err = peer.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), once)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	for _, at := range []*timestamppb.Timestamp{
		nil,
		timestamppb.New(time.Now().Add(-2 * reviewCheckMaxAge)),
		timestamppb.New(time.Now().Add(2 * reviewCheckMaxAge)),
	} {
		req := request(live)
		req.SendTime = at
		refusedRequest(req)
	}
	extra := request(live)
	extra.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 999, protowire.VarintType), 1))
	refusedRequest(extra)

	// A command other than the hashed one is refused, as is none.
	for _, command := range [][]byte{nil, []byte("systemctl stop app")} {
		req := request(live)
		req.Command = command
		refusedRequest(req)
	}

	// Incomplete requests, and messages that did not come through decryption.
	bad := []*pbs.CheckGuardrailReviewRequest{
		{RuleId: "restart", CommandSha256: sum[:], Nonce: nonce},
		{SessionId: sid, CommandSha256: sum[:], Nonce: nonce},
		{SessionId: sid, RuleId: "a\nb", CommandSha256: sum[:], Nonce: nonce},
		{SessionId: sid, RuleId: "restart", CommandSha256: sum[:8], Nonce: nonce},
		{SessionId: sid, RuleId: "restart", CommandSha256: sum[:]},
	}
	for _, req := range bad {
		_, err = h.Handler(withAuthenticatedWorkerKeyId(ctx, keyId), req)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	_, err = h.Handler(ctx, request(sid))
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

type recordedReviews struct{ got [][2]string }

func (r *recordedReviews) ReviewRequested(reviewId, projectId string) {
	r.got = append(r.got, [2]string{reviewId, projectId})
}
