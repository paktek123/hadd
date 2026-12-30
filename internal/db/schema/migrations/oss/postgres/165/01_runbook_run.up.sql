-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- What one run approval is for (docs/rfc/runbooks.md): the runbook and the
  -- ssh session the run goes through. A session carries at most one run.
  -- Nothing creates a row yet: there is no run request API.
  create table runbook_run (
    approval_id text primary key
      constraint runbook_approval_fkey
        references runbook_approval(public_id)
        on delete cascade
        on update cascade,
    session_id wt_public_id not null
      constraint session_fkey
        references session(public_id)
        on delete cascade
        on update cascade
      constraint runbook_run_session_id_uq
        unique,
    runbook_id wt_public_id not null
      constraint runbook_definition_fkey
        references runbook_definition(public_id)
        on delete cascade
        on update cascade,
    create_time wt_timestamp
  );
  comment on table runbook_run is
    'runbook_run is a table where each row names the runbook and the session of one '
    'run approval. Nothing creates these rows yet.';

  create index runbook_run_runbook_id_idx on runbook_run (runbook_id);

  create trigger immutable_columns before update on runbook_run
    for each row execute procedure immutable_columns('approval_id', 'session_id', 'runbook_id', 'create_time');

  create trigger default_create_time_column before insert on runbook_run
    for each row execute procedure default_create_time();
commit;
