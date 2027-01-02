// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrailrules

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/guardrailrules"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFromPB_Mssql(t *testing.T) {
	in := &pb.GuardrailRule{
		ScopeId: "global", Name: "n", MatchKind: "prefix", Pattern: "drop table",
		Action: string(guardrails.ActionDeny), TargetIds: []string{"tms_1234567890"},
	}
	r, err := fromPB(in)
	require.NoError(t, err)
	assert.Equal(t, []string{"tms_1234567890"}, r.Selectors.TargetIDs)

	in.Action = "require_review"
	_, err = fromPB(in)
	assert.ErrorContains(t, err, "require_review is not yet supported")
}
