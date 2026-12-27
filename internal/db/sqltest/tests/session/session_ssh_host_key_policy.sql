-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(7);


  update target_ssh
     set host_key_policy_keys = 'ssh-ed25519 AAAAbefore', host_key_policy_cas = 'ssh-ed25519 AAAAca'
   where public_id = 'tssh______cb';

  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id,  certificate,  endpoint)
  values
    ('p____bcolors', 'tssh______cb', 's3_____clare', 'u______clare', 'tok____clare', 'abc'::bytea, 'ep1'),
    ('p____bcolors', 't_________cb', 's3_____cindy', 'u______cindy', 'tok____cindy', 'abc'::bytea, 'ep1');

  -- a session keeps the policy of the time it was created
  update target_ssh
     set host_key_policy_keys = 'ssh-ed25519 AAAAafter', host_key_policy_cas = ''
   where public_id = 'tssh______cb';
  select is(host_key_policy_keys, 'ssh-ed25519 AAAAbefore') from session_ssh_host_key_policy where session_id = 's3_____clare';
  select is(host_key_policy_cas, 'ssh-ed25519 AAAAca') from session_ssh_host_key_policy where session_id = 's3_____clare';

  -- sessions of other target types have no snapshot
  select is(count(*), 0::bigint) from session_ssh_host_key_policy where session_id = 's3_____cindy';

  -- the snapshot cannot be changed
  select throws_ok($$update session_ssh_host_key_policy set host_key_policy_keys = '' where session_id = 's3_____clare'$$,
    '23601', null, 'snapshot keys updated');
  select throws_ok($$update session_ssh_host_key_policy set host_key_policy_cas = '' where session_id = 's3_____clare'$$,
    '23601', null, 'snapshot cas updated');

  -- it is deleted with the session
  select is(count(*), 1::bigint) from session_ssh_host_key_policy where session_id = 's3_____clare';
  delete from session where public_id = 's3_____clare';
  select is(count(*), 0::bigint) from session_ssh_host_key_policy where session_id = 's3_____clare';

  select * from finish();
rollback;
