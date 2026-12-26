// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"testing"
	"time"

	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestApproveForShorterDuration(t *testing.T) {
	s := newTestService(t)
	it := create(t, s)
	_, err := s.ApproveAccessRequest(as(approver), &pbs.ApproveAccessRequestRequest{Id: it.Id, Version: it.Version, DurationSeconds: 3601})
	assert.Equal(t, codes.InvalidArgument, code(err))
	resp, err := s.ApproveAccessRequest(as(approver), &pbs.ApproveAccessRequestRequest{Id: it.Id, Version: it.Version, DurationSeconds: 600})
	require.NoError(t, err)
	assert.Equal(t, fixedClock{}.Now().Add(10*time.Minute), resp.Item.ExpirationTime.AsTime())
	assert.EqualValues(t, 3600, resp.Item.DurationSeconds)
}
