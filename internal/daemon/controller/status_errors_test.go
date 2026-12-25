// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"errors"
	"net/http"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestStatusToApiError(t *testing.T) {
	t.Parallel()
	ours := &grpc.UnaryServerInfo{FullMethod: "/controller.api.services.v1.AccessRequestService/CreateAccessRequest"}
	for code, want := range map[codes.Code]int{
		codes.InvalidArgument:  http.StatusBadRequest,
		codes.Unauthenticated:  http.StatusUnauthorized,
		codes.PermissionDenied: http.StatusForbidden,
		codes.NotFound:         http.StatusNotFound,
		codes.Aborted:          http.StatusConflict,
	} {
		var apiErr *handlers.ApiError
		require.ErrorAs(t, statusToApiError(ours, status.Error(code, "fixed 100%")), &apiErr, code.String())
		assert.EqualValues(t, want, apiErr.Status, code.String())
		assert.Equal(t, "fixed 100%", apiErr.Inner.GetMessage())
	}

	// Internal errors, plain errors and other services are unchanged.
	for _, err := range []error{status.Error(codes.Internal, "x"), errors.New("x"), nil} {
		assert.Equal(t, err, statusToApiError(ours, err))
	}
	other := &grpc.UnaryServerInfo{FullMethod: "/controller.api.services.v1.TargetService/GetTarget"}
	denied := status.Error(codes.PermissionDenied, "x")
	assert.Equal(t, denied, statusToApiError(other, denied))
}
