// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"strings"

	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/gen/controller/api/services"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// statusToApiError turns the gRPC status errors of the services that return
// them into API errors. Without this the HTTP gateway reports every one of
// them, a refusal included, as 500 Internal. Their messages are fixed strings.
// Other services and other errors are returned unchanged.
func statusToApiError(info *grpc.UnaryServerInfo, err error) error {
	if err == nil || info == nil {
		return err
	}
	if !strings.HasPrefix(info.FullMethod, "/"+services.AccessRequestService_ServiceDesc.ServiceName+"/") &&
		!strings.HasPrefix(info.FullMethod, "/"+services.RunbookService_ServiceDesc.ServiceName+"/") &&
		!strings.HasPrefix(info.FullMethod, "/"+services.GuardrailRuleService_ServiceDesc.ServiceName+"/") &&
		!strings.HasPrefix(info.FullMethod, "/"+services.MaskingRuleService_ServiceDesc.ServiceName+"/") &&
		!strings.HasPrefix(info.FullMethod, "/"+services.GuardrailReviewService_ServiceDesc.ServiceName+"/") {
		return err
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument, codes.NotFound, codes.PermissionDenied, codes.Unauthenticated, codes.Aborted, codes.FailedPrecondition:
		return handlers.ApiErrorWithCodeAndMessage(st.Code(), "%s", st.Message())
	}
	return err
}
