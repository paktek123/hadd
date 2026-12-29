-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Reviews of commands that matched a require_review guardrail rule
  -- (docs/rfc/guardrails.md). Nothing creates a row yet: require_review is
  -- still refused everywhere.
  create table guardrail_review (
    public_id text primary key
      constraint public_id_must_be_1_to_128_bytes
        check(octet_length(public_id) between 1 and 128),
    -- not a foreign key: rules of the controller configuration are not stored
    rule_id text not null
      constraint rule_id_must_be_1_to_128_bytes
        check(octet_length(rule_id) between 1 and 128),
    target_id text not null
      constraint target_fkey
        references target(public_id)
        on delete cascade
        on update cascade,
    requester_id wt_user_id not null
      constraint requester_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    -- SHA-256 of the exact command bytes. It must not be logged or returned.
    command_hash text not null
      constraint command_hash_must_be_a_sha256
        check(command_hash ~ '^[0-9a-f]{64}$'),
    state text not null default 'pending'
      constraint only_predefined_guardrail_review_states_allowed
        check(state in ('pending', 'approved', 'denied', 'consumed', 'expired')),
    approver_id text
      constraint approver_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    create_time wt_timestamp,
    expire_time timestamp with time zone not null,
    constraint approver_must_differ_from_requester
      check(approver_id <> requester_id),
    constraint approver_must_match_state
      check(
        (state = 'pending' and approver_id is null) or
        (state in ('approved', 'denied', 'consumed') and approver_id is not null) or
        state = 'expired'
      ),
    constraint expire_time_must_be_within_1_hour
      check(expire_time > create_time and expire_time <= create_time + interval '1 hour')
  );
  comment on table guardrail_review is
    'guardrail_review is a table where each row is the review of one command '
    'that a require_review guardrail rule refused. Nothing creates these rows yet.';

  -- One open review for the same rule, target, user and command.
  create unique index guardrail_review_open_uq
    on guardrail_review (requester_id, target_id, rule_id, command_hash)
    where state in ('pending', 'approved');
  create index guardrail_review_target_id_idx on guardrail_review (target_id);
  create index guardrail_review_approver_id_idx on guardrail_review (approver_id);

  create trigger immutable_columns before update on guardrail_review
    for each row execute procedure immutable_columns(
      'public_id', 'rule_id', 'target_id', 'requester_id', 'command_hash', 'create_time', 'expire_time');

  create trigger default_create_time_column before insert on guardrail_review
    for each row execute procedure default_create_time();

  -- A review starts pending, is decided once and is used at most once. An open
  -- review can be closed as expired.
  create function guardrail_review_enforce_state() returns trigger
  as $$
  begin
    if tg_op = 'INSERT' then
      if new.state <> 'pending' then
        raise exception 'a guardrail review starts pending' using errcode = '23601';
      end if;
      return new;
    end if;
    if old.state = 'pending' and new.state in ('approved', 'denied') then
      return new;
    end if;
    if old.state = 'approved' and new.state = 'consumed'
       and new.approver_id is not distinct from old.approver_id then
      return new;
    end if;
    if old.state in ('pending', 'approved') and new.state = 'expired'
       and new.approver_id is not distinct from old.approver_id then
      return new;
    end if;
    raise exception 'invalid guardrail_review change from state %', old.state using errcode = '23601';
  end;
  $$ language plpgsql;
  comment on function guardrail_review_enforce_state is
    'guardrail_review_enforce_state allows only pending to approved or denied, '
    'approved to consumed, and either of the open states to expired.';

  create trigger guardrail_review_enforce_state before insert or update on guardrail_review
    for each row execute function guardrail_review_enforce_state();
commit;
