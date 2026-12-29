-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(10);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_http
    (project_id, public_id, name, ca_certificate, tls_server_name)
  values
    ('p____bwidget', 'thttp_____sn', 'Snapshot HTTP Target', 'ca before', 'before.example.com');

  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id, certificate,  endpoint)
  values
    ('p____bwidget', 'thttp_____sn', 's1_____http_', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1'),
    ('p____bwidget', 't_________wb', 's1_____tcp__', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1');

  -- a session keeps the settings of the time it was created
  update target_http
     set ca_certificate = 'ca after', tls_server_name = 'after.example.com'
   where public_id = 'thttp_____sn';
  select is(upstream_scheme,    'https')              from session_http_upstream where session_id = 's1_____http_';
  select is(ca_certificate,     'ca before')          from session_http_upstream where session_id = 's1_____http_';
  select is(tls_server_name,    'before.example.com') from session_http_upstream where session_id = 's1_____http_';
  select is(injects_credential, false)                from session_http_upstream where session_id = 's1_____http_';

  -- sessions of other target types have no snapshot
  select is(count(*), 0::bigint) from session_http_upstream where session_id = 's1_____tcp__';

  -- the snapshot cannot be changed
  select throws_ok($$update session_http_upstream set upstream_scheme = 'http' where session_id = 's1_____http_'$$,
    '23601', null, 'snapshot scheme updated');
  select throws_ok($$update session_http_upstream set ca_certificate = null where session_id = 's1_____http_'$$,
    '23601', null, 'snapshot CA updated');
  select throws_ok($$update session_http_upstream set injects_credential = true where session_id = 's1_____http_'$$,
    '23601', null, 'snapshot credential flag updated');

  -- it is deleted with the session
  select is(count(*), 1::bigint) from session_http_upstream where session_id = 's1_____http_';
  delete from session where public_id = 's1_____http_';
  select is(count(*), 0::bigint) from session_http_upstream where session_id = 's1_____http_';

  select * from finish();
rollback;
