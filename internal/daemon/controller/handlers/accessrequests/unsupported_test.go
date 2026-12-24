// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"fmt"
	"testing"

	"github.com/paktek123/hadd/internal/accessrequest"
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
