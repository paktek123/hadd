-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Stored analyzer rules (#252). The controller reads this table when it
  -- builds the rule sets of a session. A rule names targets only. Nothing
  -- writes it yet, and no permission or grant resource is added here.

  create table analyzer_rule (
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
    target_ids text[] not null
      constraint target_ids_must_name_1_to_100_targets
        check(cardinality(target_ids) between 1 and 100),
    -- exactly one of all_statements and triggers is set: what is sent to the
    -- model leaves the deployment, so sending everything is asked for
    all_statements boolean not null default false,
    -- 100 and 64 are aianalyzer.MaxRuleTriggers and MaxTriggerLength
    triggers text[] not null default '{}'
      constraint triggers_must_be_at_most_100
        check(cardinality(triggers) <= 100),
    low_action text not null
      constraint low_action_must_be_known
        check(low_action in ('allow', 'warn', 'block', 'require_approval')),
    medium_action text not null
      constraint medium_action_must_be_known
        check(medium_action in ('allow', 'warn', 'block', 'require_approval')),
    high_action text not null
      constraint high_action_must_be_known
        check(high_action in ('allow', 'warn', 'block', 'require_approval')),
    enabled boolean not null,
    create_time wt_timestamp,
    update_time wt_timestamp,
    version wt_version,
    constraint all_statements_or_triggers
      check(all_statements = (cardinality(triggers) = 0))
  );
  comment on table analyzer_rule is
    'analyzer_rule is a table where each row is a stored analyzer rule owned by a scope. '
    'Nothing creates these rows yet.';

  create index analyzer_rule_scope_id_idx on analyzer_rule (scope_id);

  create trigger immutable_columns before update on analyzer_rule
    for each row execute procedure immutable_columns('public_id', 'scope_id', 'create_time');

  create trigger update_version_column after update on analyzer_rule
    for each row execute procedure update_version_column();

  create trigger update_time_column before update on analyzer_rule
    for each row execute procedure update_time_column();

  create trigger default_create_time_column before insert on analyzer_rule
    for each row execute procedure default_create_time();
commit;
