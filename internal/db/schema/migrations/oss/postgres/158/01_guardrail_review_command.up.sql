-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- What the approver of a guardrail review is shown: the command after the
  -- masking detectors, encrypted with the project's database key
  -- (docs/rfc/guardrails.md, security decision 7). Nothing creates a row yet.
  create table guardrail_review_command (
    review_id text primary key
      constraint guardrail_review_fkey
        references guardrail_review(public_id)
        on delete cascade
        on update cascade,
    project_id wt_public_id not null
      constraint iam_scope_project_fkey
        references iam_scope_project(scope_id)
        on delete cascade
        on update cascade,
    ct_command bytea not null
      constraint ct_command_must_be_1_to_131072_bytes
        check(octet_length(ct_command) between 1 and 131072),
    key_id kms_private_id not null
      constraint kms_data_key_version_fkey
        references kms_data_key_version(private_id)
        on delete restrict
        on update cascade,
    create_time wt_timestamp
  );
  comment on table guardrail_review_command is
    'guardrail_review_command is a table where each row holds the encrypted, masked '
    'command of one guardrail review that is open. Nothing creates these rows yet.';

  create index guardrail_review_command_key_id_idx on guardrail_review_command (key_id);
  create index guardrail_review_command_project_id_idx on guardrail_review_command (project_id);

  create trigger immutable_columns before update on guardrail_review_command
    for each row execute procedure immutable_columns('review_id', 'project_id', 'create_time');

  create trigger default_create_time_column before insert on guardrail_review_command
    for each row execute procedure default_create_time();

  -- A command is only stored for a review that is still waiting for a decision.
  create function guardrail_review_command_require_pending() returns trigger
  as $$
  begin
    perform 1 from guardrail_review
      where public_id = new.review_id and state = 'pending' and expire_time > now()
      for update;
    if not found then
      raise exception 'a command is only stored for a pending guardrail review' using errcode = '23601';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function guardrail_review_command_require_pending is
    'guardrail_review_command_require_pending refuses a command for a review that is not pending.';

  create trigger guardrail_review_command_require_pending before insert on guardrail_review_command
    for each row execute function guardrail_review_command_require_pending();

  -- A denied, used or expired review keeps no command, whoever changes its state.
  create function guardrail_review_delete_command() returns trigger
  as $$
  begin
    if new.state in ('denied', 'consumed', 'expired') then
      delete from guardrail_review_command where review_id = new.public_id;
    end if;
    return null;
  end;
  $$ language plpgsql;
  comment on function guardrail_review_delete_command is
    'guardrail_review_delete_command deletes the command of a closed guardrail review.';

  create trigger guardrail_review_delete_command after update on guardrail_review
    for each row execute function guardrail_review_delete_command();
commit;
