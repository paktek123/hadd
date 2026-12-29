-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The audit record of a rule change holds ids and versions only. This keeps
  -- what the rule was at each version that has been replaced or deleted.
  create table guardrail_rule_history (
    public_id wt_public_id not null,
    version wt_version not null,
    scope_id wt_scope_id not null,
    name text not null,
    description text not null,
    match_kind text not null,
    pattern text not null,
    action text not null,
    all_targets boolean not null,
    target_ids text[] not null,
    selector_scope_ids text[] not null,
    role_ids text[] not null,
    principal_ids text[] not null,
    message text not null,
    enabled boolean not null,
    replaced_time wt_timestamp,
    primary key (public_id, version)
  );
  -- No foreign keys: a row outlives its rule and its scope.
  comment on table guardrail_rule_history is
    'guardrail_rule_history is a table where each row is a version of a guardrail rule '
    'that was replaced or deleted.';

  create function insert_guardrail_rule_history() returns trigger
  as $$
  begin
    insert into guardrail_rule_history
      (public_id, version, scope_id, name, description, match_kind, pattern, action,
       all_targets, target_ids, selector_scope_ids, role_ids, principal_ids, message, enabled)
    values
      (old.public_id, old.version, old.scope_id, old.name, old.description, old.match_kind, old.pattern, old.action,
       old.all_targets, old.target_ids, old.selector_scope_ids, old.role_ids, old.principal_ids, old.message, old.enabled);
    if tg_op = 'DELETE' then
      return old;
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function insert_guardrail_rule_history() is
    'insert_guardrail_rule_history records the old row of a changed guardrail rule';

  -- The column list leaves out version, so the trigger does not fire again for
  -- the version bump that update_version_column makes. An update that changes
  -- nothing does not bump the version, so it must not record one: the next
  -- change or delete would collide with it.
  create trigger insert_guardrail_rule_history_on_update
    before update of name, description, match_kind, pattern, action, all_targets,
      target_ids, selector_scope_ids, role_ids, principal_ids, message, enabled
    on guardrail_rule
    for each row when (old.* is distinct from new.*)
    execute procedure insert_guardrail_rule_history();

  create trigger insert_guardrail_rule_history_on_delete before delete on guardrail_rule
    for each row execute procedure insert_guardrail_rule_history();

  create trigger immutable_columns before update on guardrail_rule_history
    for each row execute procedure immutable_columns(
      'public_id', 'version', 'scope_id', 'name', 'description', 'match_kind', 'pattern', 'action',
      'all_targets', 'target_ids', 'selector_scope_ids', 'role_ids', 'principal_ids', 'message',
      'enabled', 'replaced_time');
commit;
