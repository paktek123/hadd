// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/accessrequests"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// A target alias, or any other name, sent directly to the API in a grant string
// is an invalid argument and nothing is stored. The server never looks an alias
// up: only the CLI resolves one, before it builds the request.
func TestCreateRefusesTargetAliasInGrant(t *testing.T) {
	for _, grant := range []string{
		"ids=prod-db;type=target;actions=authorize-session",
		"ids=proddb;type=target;actions=authorize-session",
		"ids=prod_db;actions=authorize-session",
		"id=prod-db;type=target;actions=authorize-session",
		"ids=ttcp_1234567890,prod-db;type=target;actions=authorize-session",
		"name=prod-db;type=target;actions=authorize-session",
		"ids=ttcp_1234567890;name=prod-db;actions=authorize-session",
	} {
		t.Run(grant, func(t *testing.T) {
			s := newTestService(t)
			_, err := s.CreateAccessRequest(as(requester), &pbs.CreateAccessRequestRequest{Item: &pb.AccessRequest{
				ScopeId: "p_1", Grants: []string{grant}, Justification: "why", DurationSeconds: 3600,
			}})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, code(err))

			list, err := s.ListAccessRequests(as(approver), &pbs.ListAccessRequestsRequest{ScopeId: "p_1"})
			require.NoError(t, err)
			assert.Empty(t, list.Items)
		})
	}
}
