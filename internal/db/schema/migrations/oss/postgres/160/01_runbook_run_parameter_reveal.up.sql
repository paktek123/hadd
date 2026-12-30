-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Who has been shown the parameter values of a runbook run
  -- (docs/rfc/runbooks.md). Each user is shown them once. Nothing creates a row
  -- yet.
  create table runbook_run_parameter_reveal (
    approval_id text not null
      constraint runbook_approval_fkey
        references runbook_approval(public_id)
        on delete cascade
        on update cascade,
    user_id wt_user_id not null
      constraint iam_user_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    create_time wt_timestamp,
    primary key (approval_id, user_id)
  );
  comment on table runbook_run_parameter_reveal is
    'runbook_run_parameter_reveal is a table where each row records that one user '
    'was shown the parameter values of one runbook run. Nothing creates these rows yet.';

  create index runbook_run_parameter_reveal_user_id_idx on runbook_run_parameter_reveal (user_id);

  create trigger immutable_columns before update on runbook_run_parameter_reveal
    for each row execute procedure immutable_columns('approval_id', 'user_id', 'create_time');

  create trigger default_create_time_column before insert on runbook_run_parameter_reveal
    for each row execute procedure default_create_time();
commit;
