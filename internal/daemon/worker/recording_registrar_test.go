// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
)

func TestRecordingRegistrar(t *testing.T) {
	ctx := context.Background()
	var sent proto.Message
	answer := func(resp proto.Message, err error) recordingRegistrar {
		return recordingRegistrar{send: func(_ context.Context, m proto.Message) (proto.Message, error) {
			sent = m
			return resp, err
		}}
	}

	ok := answer(&pbs.RegisterSessionRecordingResponse{RecordingId: "sr_1234567890"}, nil)
	assert.NoError(t, ok.RegisterRecording(ctx, "s_1234567890"))
	assert.Equal(t, "s_1234567890", sent.(*pbs.RegisterSessionRecordingRequest).GetSessionId())

	for name, r := range map[string]recordingRegistrar{
		"controller error": answer(nil, errors.New("secret detail")),
		"no response":      answer(nil, nil),
		"no recording id":  answer(&pbs.RegisterSessionRecordingResponse{}, nil),
		"wrong response":   answer(&pbs.EchoUpstreamMessageResponse{}, nil),
		"no sender":        {},
	} {
		assert.ErrorIs(t, r.RegisterRecording(ctx, "s_1234567890"), errRecordingNotRegistered, name)
	}
	assert.ErrorIs(t, ok.RegisterRecording(ctx, ""), errRecordingNotRegistered)
}
