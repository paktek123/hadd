// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRecordingRegistrar(t *testing.T) {
	ctx := context.Background()
	const sessionId = "s_1234567890"
	// good answers a request as the controller does; change spoils it.
	good := func(change func(*pbs.RegisterSessionRecordingResponse)) recordingRegistrar {
		return recordingRegistrar{send: func(_ context.Context, m proto.Message) (proto.Message, error) {
			req := m.(*pbs.RegisterSessionRecordingRequest)
			resp := &pbs.RegisterSessionRecordingResponse{
				RecordingId: "sr_1234567890",
				SessionId:   req.GetSessionId(),
				Nonce:       req.GetNonce(),
			}
			if change != nil {
				change(resp)
			}
			return resp, nil
		}}
	}
	answer := func(resp proto.Message, err error) recordingRegistrar {
		return recordingRegistrar{send: func(context.Context, proto.Message) (proto.Message, error) { return resp, err }}
	}

	assert.NoError(t, good(nil).RegisterRecording(ctx, sessionId))

	// A response the relay kept from an earlier registration of the session.
	var earlier *pbs.RegisterSessionRecordingResponse
	assert.NoError(t, good(func(r *pbs.RegisterSessionRecordingResponse) {
		earlier = proto.Clone(r).(*pbs.RegisterSessionRecordingResponse)
	}).RegisterRecording(ctx, sessionId))

	// The request's own bytes, read as a response.
	reflected := recordingRegistrar{send: func(_ context.Context, m proto.Message) (proto.Message, error) {
		b, err := proto.Marshal(m)
		require.NoError(t, err)
		resp := &pbs.RegisterSessionRecordingResponse{}
		require.NoError(t, proto.Unmarshal(b, resp))
		assert.Empty(t, resp.GetRecordingId())
		assert.Empty(t, resp.GetSessionId())
		assert.Empty(t, resp.GetNonce())
		return resp, nil
	}}

	for name, r := range map[string]recordingRegistrar{
		"controller error":  answer(nil, errors.New("secret detail")),
		"no response":       answer(nil, nil),
		"empty response":    answer(&pbs.RegisterSessionRecordingResponse{}, nil),
		"wrong response":    answer(&pbs.EchoUpstreamMessageResponse{}, nil),
		"reflected request": reflected,
		"earlier response":  answer(earlier, nil),
		"another session":   good(func(r *pbs.RegisterSessionRecordingResponse) { r.SessionId = "s_0987654321" }),
		"another nonce":     good(func(r *pbs.RegisterSessionRecordingResponse) { r.Nonce = make([]byte, 32) }),
		"no recording id":   good(func(r *pbs.RegisterSessionRecordingResponse) { r.RecordingId = "" }),
		"not a recording":   good(func(r *pbs.RegisterSessionRecordingResponse) { r.RecordingId = sessionId }),
		"no sender":         {},
	} {
		assert.ErrorIs(t, r.RegisterRecording(ctx, sessionId), errRecordingNotRegistered, name)
	}
	assert.ErrorIs(t, good(nil).RegisterRecording(ctx, ""), errRecordingNotRegistered)
}
