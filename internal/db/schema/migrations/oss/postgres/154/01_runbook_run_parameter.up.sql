-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Parameter values of a requested runbook run, encrypted with the project's
  -- database key (docs/rfc/runbooks.md). Nothing creates a row yet.
  create table runbook_run_parameter (
    approval_id text primary key
      constraint runbook_approval_fkey
        references runbook_approval(public_id)
        on delete cascade
        on update cascade,
    project_id wt_public_id not null
      constraint iam_scope_project_fkey
        references iam_scope_project(scope_id)
        on delete cascade
        on update cascade,
    ct_parameters bytea not null
      constraint ct_parameters_must_be_1_to_131072_bytes
        check(octet_length(ct_parameters) between 1 and 131072),
    key_id kms_private_id not null
      constraint kms_data_key_version_fkey
        references kms_data_key_version(private_id)
        on delete restrict
        on update cascade,
    create_time wt_timestamp
  );
  comment on table runbook_run_parameter is
    'runbook_run_parameter is a table where each row holds the encrypted parameter '
    'values of one runbook run that is waiting to run. Nothing creates these rows yet.';

  create index runbook_run_parameter_key_id_idx on runbook_run_parameter (key_id);
  create index runbook_run_parameter_project_id_idx on runbook_run_parameter (project_id);

  create trigger immutable_columns before update on runbook_run_parameter
    for each row execute procedure immutable_columns('approval_id', 'project_id', 'create_time');

  create trigger default_create_time_column before insert on runbook_run_parameter
    for each row execute procedure default_create_time();

  -- Values are only stored for a run that is still waiting for a decision.
  create function runbook_run_parameter_require_pending() returns trigger
  as $$
  begin
    perform 1 from runbook_approval
      where public_id = new.approval_id and state = 'pending' and expire_time > now()
      for update;
    if not found then
      raise exception 'parameters are only stored for a pending runbook approval' using errcode = '23601';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function runbook_run_parameter_require_pending is
    'runbook_run_parameter_require_pending refuses parameters for a run that is not pending.';

  create trigger runbook_run_parameter_require_pending before insert on runbook_run_parameter
    for each row execute function runbook_run_parameter_require_pending();

  -- A denied or used approval keeps no values, whoever changes its state.
  create function runbook_approval_delete_parameters() returns trigger
  as $$
  begin
    if new.state in ('denied', 'consumed') then
      delete from runbook_run_parameter where approval_id = new.public_id;
    end if;
    return null;
  end;
  $$ language plpgsql;
  comment on function runbook_approval_delete_parameters is
    'runbook_approval_delete_parameters deletes the parameters of a denied or consumed approval.';

  create trigger runbook_approval_delete_parameters after update on runbook_approval
    for each row execute function runbook_approval_delete_parameters();
commit;
