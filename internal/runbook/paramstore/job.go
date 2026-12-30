// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package paramstore

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/scheduler"
)

// deleteInterval is how often the values of lapsed approvals are deleted.
const deleteInterval = 10 * time.Minute

type deleteExpiredJob struct{ repo *Repository }

func (j deleteExpiredJob) Status() scheduler.JobStatus { return scheduler.JobStatus{} }

func (j deleteExpiredJob) Run(ctx context.Context, _ time.Duration) error {
	_, err := j.repo.DeleteExpired(ctx)
	return err
}

func (j deleteExpiredJob) NextRunIn(context.Context) (time.Duration, error) {
	return deleteInterval, nil
}

func (j deleteExpiredJob) Name() string { return "runbook_run_parameter_delete" }

func (j deleteExpiredJob) Description() string {
	return "Deletes the parameter values of lapsed runbook approvals"
}

// RegisterJob registers the job that deletes the values of lapsed approvals.
func RegisterJob(ctx context.Context, s *scheduler.Scheduler, repo *Repository) error {
	const op = "paramstore.RegisterJob"
	if s == nil || repo == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "missing scheduler or repository")
	}
	if err := s.RegisterJob(ctx, deleteExpiredJob{repo: repo}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
