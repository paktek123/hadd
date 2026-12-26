// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nopAudit struct{}

func (nopAudit) Emit(context.Context, Event) error { return nil }

func TestCreateUsesTheDefaultDuration(t *testing.T) {
	cfg := ServiceConfig{
		Repo:   NewMemRepository(),
		Policy: ApprovalPolicy{MaxTTL: time.Hour},
		Audit:  nopAudit{},
		Clock:  SystemClock{},
		NewId:  func() (string, error) { return "ar_1", nil },
	}
	grants := []string{"ids=ttcp_1;type=target;actions=authorize-session"}
	ctx := context.Background()

	s, err := NewService(cfg)
	require.NoError(t, err)
	_, err = s.Create(ctx, Actor{Id: "u_1"}, "p_1", grants, "why", 0)
	assert.ErrorIs(t, err, ErrInvalidInput, "no default: a duration is required")

	cfg.DefaultDuration = 10 * time.Minute
	s, err = NewService(cfg)
	require.NoError(t, err)
	r, err := s.Create(ctx, Actor{Id: "u_1"}, "p_1", grants, "why", 0)
	require.NoError(t, err)
	assert.Equal(t, 10*time.Minute, r.Duration)

	cfg.DefaultDuration = 2 * time.Hour
	_, err = NewService(cfg)
	assert.ErrorIs(t, err, ErrInvalidPolicy)
}
