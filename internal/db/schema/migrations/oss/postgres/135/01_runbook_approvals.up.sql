-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Run approvals (docs/rfc/runbooks.md). Nothing creates a row yet: there is
  -- no run request API.
  create table runbook_approval (
    public_id text primary key
      constraint public_id_must_be_1_to_128_bytes
        check(octet_length(public_id) between 1 and 128),
    requester_id wt_user_id not null
      constraint requester_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    -- canonical encoding of an approval.Binding. It holds a hash of the
    -- parameter values and must not be logged or returned.
    fingerprint text not null
      constraint fingerprint_must_be_1_to_65536_bytes
        check(octet_length(fingerprint) between 1 and 65536),
    state text not null default 'pending'
      constraint only_predefined_runbook_approval_states_allowed
        check(state in ('pending', 'approved', 'denied', 'consumed')),
    -- null until decided, which wt_user_id does not allow. Deleting the
    -- approver removes the approval.
    approver_id text
      constraint approver_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    create_time wt_timestamp,
    expire_time timestamp with time zone not null,
    constraint approver_must_differ_from_requester
      check(approver_id <> requester_id),
    constraint approver_set_exactly_when_decided
      check((state = 'pending') = (approver_id is null)),
    -- 7 days is approvalstore.MaxTTL
    constraint expire_time_must_be_within_7_days
      check(expire_time > create_time and expire_time <= create_time + interval '7 days')
  );
  comment on table runbook_approval is
    'runbook_approval is a table where each row is the approval of one runbook run. '
    'Nothing creates these rows yet.';

  create index runbook_approval_requester_id_idx on runbook_approval (requester_id);
  create index runbook_approval_approver_id_idx on runbook_approval (approver_id);

  create trigger immutable_columns before update on runbook_approval
    for each row execute procedure immutable_columns('public_id', 'requester_id', 'fingerprint', 'create_time', 'expire_time');

  create trigger default_create_time_column before insert on runbook_approval
    for each row execute procedure default_create_time();

  -- An approval starts pending, is decided once and is used at most once.
  create function runbook_approval_enforce_state() returns trigger
  as $$
  begin
    if tg_op = 'INSERT' then
      if new.state <> 'pending' then
        raise exception 'a runbook approval starts pending' using errcode = '23601';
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
    raise exception 'invalid runbook_approval change from state %', old.state using errcode = '23601';
  end;
  $$ language plpgsql;
  comment on function runbook_approval_enforce_state is
    'runbook_approval_enforce_state allows only pending to approved or denied, and approved to consumed.';

  create trigger runbook_approval_enforce_state before insert or update on runbook_approval
    for each row execute function runbook_approval_enforce_state();
commit;
