-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Inert schema for stored guardrail rules. It mirrors guardrails.Rule. Nothing
  -- reads or writes this table yet, and no permission or grant resource is
  -- added here.

  create table guardrail_rule (
    public_id wt_public_id primary key,
    scope_id wt_scope_id not null
      constraint iam_scope_fkey
        references iam_scope(public_id)
        on delete cascade
        on update cascade,
    name text not null default ''
      constraint name_must_be_at_most_256_bytes
        check(octet_length(name) <= 256),
    description text not null default ''
      constraint description_must_be_at_most_1024_bytes
        check(octet_length(description) <= 1024),
    match_kind text not null
      constraint match_kind_must_be_prefix_or_regexp
        check(match_kind in ('prefix', 'regexp')),
    -- 4096 is guardrails.HardMaxPatternLen
    pattern text not null
      constraint pattern_must_be_1_to_4096_bytes
        check(octet_length(pattern) between 1 and 4096),
    -- require_review is left out until something enforces it
    action text not null
      constraint action_must_be_deny
        check(action = 'deny'),
    -- empty selectors match nothing
    all_targets boolean not null default false,
    target_ids text[] not null default '{}',
    selector_scope_ids text[] not null default '{}',
    role_ids text[] not null default '{}',
    principal_ids text[] not null default '{}',
    -- 1024 is guardrails.HardMaxMessageLen
    message text not null default ''
      constraint message_must_be_at_most_1024_bytes
        check(octet_length(message) <= 1024),
    enabled boolean not null,
    create_time wt_timestamp,
    update_time wt_timestamp,
    version wt_version
  );
  comment on table guardrail_rule is
    'guardrail_rule is a table where each row is a stored guardrail rule owned by a scope. '
    'Nothing creates these rows yet.';

  create index guardrail_rule_scope_id_idx on guardrail_rule (scope_id);

  create trigger immutable_columns before update on guardrail_rule
    for each row execute procedure immutable_columns('public_id', 'scope_id', 'create_time');

  create trigger update_version_column after update on guardrail_rule
    for each row execute procedure update_version_column();

  create trigger update_time_column before update on guardrail_rule
    for each row execute procedure update_time_column();

  create trigger default_create_time_column before insert on guardrail_rule
    for each row execute procedure default_create_time();

  insert into oplog_ticket
    (name,             version)
  values
    ('guardrail_rule', 1)
  on conflict do nothing;
commit;
