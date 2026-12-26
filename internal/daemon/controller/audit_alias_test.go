// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/alias"
	"github.com/stretchr/testify/assert"
)

func TestAuditRequestRecordsTheAliasUsed(t *testing.T) {
	ctx := context.Background()
	got := auditRequest(ctx, nil)
	assert.Empty(t, got.AliasId)
	assert.Empty(t, got.AliasValue)

	ctx = alias.NewContext(ctx, &alias.Alias{PublicId: "alt_1234567890", Value: "prod-db"})
	got = auditRequest(ctx, nil)
	assert.Equal(t, "alt_1234567890", got.AliasId)
	assert.Equal(t, "prod-db", got.AliasValue)
}
