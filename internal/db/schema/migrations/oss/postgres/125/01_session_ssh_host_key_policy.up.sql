-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The ssh target host key policy as it was when the session was authorized.
  -- The session input is built from it, so editing the target does not change
  -- a running session. The values are public keys, not secrets.
  create table session_ssh_host_key_policy (
    session_id wt_public_id primary key
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    host_key_policy_keys text not null,
    host_key_policy_cas text not null
  );
  comment on table session_ssh_host_key_policy is
    'session_ssh_host_key_policy is the host key policy snapshot of an ssh session.';

  create trigger immutable_columns before update on session_ssh_host_key_policy
    for each row execute procedure immutable_columns('session_id', 'host_key_policy_keys', 'host_key_policy_cas');

  -- The snapshot is taken by the database in the statement that creates the
  -- session, so no code path can create an ssh session without it.
  create function insert_session_ssh_host_key_policy() returns trigger
  as $$
  begin
    insert into session_ssh_host_key_policy
      (session_id, host_key_policy_keys, host_key_policy_cas)
    select new.public_id, host_key_policy_keys, host_key_policy_cas
      from target_ssh
     where public_id = new.target_id;
    return new;
  end;
  $$ language plpgsql;

  create trigger insert_session_ssh_host_key_policy after insert on session
    for each row execute procedure insert_session_ssh_host_key_policy();

  -- Sessions that already exist keep the policy their target has now, which is
  -- what they were using.
  insert into session_ssh_host_key_policy
    (session_id, host_key_policy_keys, host_key_policy_cas)
  select s.public_id, t.host_key_policy_keys, t.host_key_policy_cas
    from session s
    join target_ssh t on t.public_id = s.target_id;
commit;
