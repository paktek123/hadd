// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// The marker is what is detected. The body stands for the key.
const combinedPem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----\nCANARYKEY\n-----END RSA PRIVATE KEY-----\n"

func privateKeyRequests(t *testing.T) []proto.Message {
	t.Helper()
	untyped, err := structpb.NewStruct(map[string]any{"ca_certificate": combinedPem})
	require.NoError(t, err)
	return []proto.Message{
		&pbs.CreateTargetRequest{Item: &pb.Target{Attrs: &pb.Target_HttpTargetAttributes{
			HttpTargetAttributes: &pb.HttpTargetAttributes{CaCertificate: wrapperspb.String(combinedPem)},
		}}},
		&pbs.UpdateTargetRequest{Item: &pb.Target{Attrs: &pb.Target_KubernetesTargetAttributes{
			KubernetesTargetAttributes: &pb.KubernetesTargetAttributes{CaCertificate: wrapperspb.String(combinedPem)},
		}}},
		&pbs.CreateTargetRequest{Item: &pb.Target{Attrs: &pb.Target_Attributes{Attributes: untyped}}},
	}
}

func TestPrivateKeyInCAFieldNotAudited(t *testing.T) {
	dir := t.TempDir()
	e, err := event.NewEventer(hclog.NewNullLogger(), new(sync.Mutex), "test", event.EventerConfig{
		AuditEnabled: true,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.AuditType},
			FileConfig:  &event.FileSinkTypeConfig{Path: dir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	})
	require.NoError(t, err)

	for _, req := range privateKeyRequests(t) {
		ctx, err := event.NewEventerContext(context.Background(), e)
		require.NoError(t, err)
		ctx, err = event.NewRequestInfoContext(ctx, &event.RequestInfo{Id: "req", EventId: "e_req"})
		require.NoError(t, err)
		original := proto.Clone(req)

		_, err = eventsRequestInterceptor(ctx)(ctx, req, nil, func(_ context.Context, got any) (any, error) {
			assert.True(t, proto.Equal(original, got.(proto.Message)), "the handler sees what was sent, to refuse it")
			return nil, nil
		})
		require.NoError(t, err)
		require.NoError(t, event.WriteAudit(ctx, "test", event.WithFlush()))
	}

	logged, err := os.ReadFile(filepath.Join(dir, "events.log"))
	require.NoError(t, err)
	assert.Contains(t, string(logged), redactedPrivateKey)
	assert.NotContains(t, string(logged), "CANARYKEY")
}
