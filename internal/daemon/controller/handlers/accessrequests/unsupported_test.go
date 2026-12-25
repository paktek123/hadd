// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"fmt"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/accessrequests"
	"github.com/paktek123/hadd/internal/accessrequest"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMapErrUnsupportedIsInvalidArgument(t *testing.T) {
	st, ok := status.FromError(mapErr(fmt.Errorf("%w: scope_id must be a project scope", accessrequest.ErrUnsupported)))
	assert.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "not yet supported")
}

func TestCreateUnsupportedIsInvalidArgument(t *testing.T) {
	tests := map[string]struct {
		scope, grant string
	}{
		"org scope":    {"o_1", grantA},
		"other action": {"p_1", "ids=ttcp_1;actions=read"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := newTestService(t).CreateAccessRequest(as(requester), &pbs.CreateAccessRequestRequest{Item: &pb.AccessRequest{
				ScopeId: tt.scope, Grants: []string{tt.grant}, Justification: "why", DurationSeconds: 3600,
			}})
			assert.Equal(t, codes.InvalidArgument, code(err))
			assert.ErrorContains(t, err, "not yet supported")
		})
	}
}
