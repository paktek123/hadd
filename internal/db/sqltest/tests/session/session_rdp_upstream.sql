-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(8);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_rdp
    (project_id, public_id, name, ca_certificate, tls_server_name)
  values
    ('p____bwidget', 'trdp______sn', 'Snapshot RDP Target', 'ca before', 'before.example.com');

  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id, certificate,  endpoint)
  values
    ('p____bwidget', 'trdp______sn', 's1_____rdp__', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1'),
    ('p____bwidget', 't_________wb', 's1_____tcp__', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1');

  -- a session keeps the settings of the time it was created
  update target_rdp
     set ca_certificate = 'ca after', tls_server_name = 'after.example.com'
   where public_id = 'trdp______sn';
  select is(ca_certificate,  'ca before')          from session_rdp_upstream where session_id = 's1_____rdp__';
  select is(tls_server_name, 'before.example.com') from session_rdp_upstream where session_id = 's1_____rdp__';

  -- a target without an injected credential source injects none
  select is(injects_credential, false) from session_rdp_upstream where session_id = 's1_____rdp__';

  -- sessions of other target types have no snapshot
  select is(count(*), 0::bigint) from session_rdp_upstream where session_id = 's1_____tcp__';

  -- a server name with white space is refused
  select throws_ok($$update target_rdp set tls_server_name = 'a b' where public_id = 'trdp______sn'$$,
    '23514', null, 'server name with a space stored');

  -- the snapshot cannot be changed
  select throws_ok($$update session_rdp_upstream set injects_credential = true where session_id = 's1_____rdp__'$$,
    '23601', null, 'snapshot updated');

  -- it is deleted with the session
  select is(count(*), 1::bigint) from session_rdp_upstream where session_id = 's1_____rdp__';
  delete from session where public_id = 's1_____rdp__';
  select is(count(*), 0::bigint) from session_rdp_upstream where session_id = 's1_____rdp__';

  select * from finish();
rollback;
