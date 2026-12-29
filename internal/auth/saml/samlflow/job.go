// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlflow

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/scheduler"
)

// purgeInterval is how often expired login state is deleted.
const purgeInterval = 10 * time.Minute

type purgeJob struct{ store *Store }

func (j purgeJob) Status() scheduler.JobStatus { return scheduler.JobStatus{} }

func (j purgeJob) Run(ctx context.Context, _ time.Duration) error { return j.store.Purge(ctx) }

func (j purgeJob) NextRunIn(context.Context) (time.Duration, error) { return purgeInterval, nil }

func (j purgeJob) Name() string { return "saml_login_state_purge" }

func (j purgeJob) Description() string { return "Deletes expired SAML login state" }

// RegisterJob registers the job that deletes expired login state.
func RegisterJob(ctx context.Context, s *scheduler.Scheduler, store *Store) error {
	const op = "samlflow.RegisterJob"
	if s == nil || store == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "missing scheduler or store")
	}
	if err := s.RegisterJob(ctx, purgeJob{store: store}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
