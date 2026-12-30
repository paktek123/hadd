// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type contextStream struct{ grpc.ServerStream }

func (contextStream) Context() context.Context { return context.Background() }

// A panic in a streaming call is answered with an error and does not stop the
// controller.
func Test_streamInterceptorChainRecovers(t *testing.T) {
	t.Parallel()
	chain := streamInterceptorChain(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		return next(srv, ss)
	})
	err := chain(nil, contextStream{}, &grpc.StreamServerInfo{}, func(any, grpc.ServerStream) error {
		panic("test panic")
	})
	assert.Equal(t, codes.Internal, status.Code(err))
}
