// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package reviewdb

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/scheduler"
)

// deleteInterval is how often the commands of lapsed reviews are deleted.
const deleteInterval = 10 * time.Minute

type deleteExpiredJob struct{ store *CommandStore }

func (j deleteExpiredJob) Status() scheduler.JobStatus { return scheduler.JobStatus{} }

func (j deleteExpiredJob) Run(ctx context.Context, _ time.Duration) error {
	_, err := j.store.DeleteExpired(ctx)
	return err
}

func (j deleteExpiredJob) NextRunIn(context.Context) (time.Duration, error) {
	return deleteInterval, nil
}

func (j deleteExpiredJob) Name() string { return "guardrail_review_command_delete" }

func (j deleteExpiredJob) Description() string {
	return "Deletes the commands of lapsed guardrail reviews"
}

// RegisterJob registers the job that deletes the commands of lapsed reviews.
func RegisterJob(ctx context.Context, s *scheduler.Scheduler, store *CommandStore) error {
	const op = "reviewdb.RegisterJob"
	if s == nil || store == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "missing scheduler or store")
	}
	if err := s.RegisterJob(ctx, deleteExpiredJob{store: store}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
