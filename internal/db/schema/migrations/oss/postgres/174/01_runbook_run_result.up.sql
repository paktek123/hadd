-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- What a runbook run was when it started, and which worker was given it, so
  -- that only that worker can report how it finished and the finish event names
  -- what ran (docs/rfc/runbooks.md). No parameter value is stored.
  create table runbook_run_start (
    approval_id text primary key
      constraint runbook_run_fkey
        references runbook_run(approval_id)
        on delete cascade
        on update cascade,
    worker_id text not null
      constraint runbook_run_start_worker_id_not_empty
        check(length(trim(worker_id)) > 0),
    commit_sha text not null,
    script_sha256 text not null,
    -- The parameter names, separated by spaces.
    param_names text not null default '',
    create_time wt_timestamp
  );
  comment on table runbook_run_start is
    'runbook_run_start is a table where each row records one runbook run that was sent to a worker.';

  create trigger immutable_columns before update on runbook_run_start
    for each row execute procedure immutable_columns('approval_id', 'worker_id', 'commit_sha', 'script_sha256', 'param_names', 'create_time');

  create trigger default_create_time_column before insert on runbook_run_start
    for each row execute procedure default_create_time();

  -- A run finishes once.
  create table runbook_run_finish (
    approval_id text primary key
      constraint runbook_run_start_fkey
        references runbook_run_start(approval_id)
        on delete cascade
        on update cascade,
    outcome text not null
      constraint runbook_run_finish_outcome_valid
        check(outcome in ('success', 'failure', 'unknown', 'not_run')),
    create_time wt_timestamp
  );
  comment on table runbook_run_finish is
    'runbook_run_finish is a table where each row records how a worker reported one runbook run to have finished.';

  create trigger immutable_columns before update on runbook_run_finish
    for each row execute procedure immutable_columns('approval_id', 'outcome', 'create_time');

  create trigger default_create_time_column before insert on runbook_run_finish
    for each row execute procedure default_create_time();
commit;
