-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(9);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_postgres
    (project_id, public_id, name, ca_certificate, tls_server_name)
  values
    ('p____bwidget', 'tpg_______sn', 'Snapshot Postgres Target', 'ca before', 'before.example.com');
  insert into target_mysql
    (project_id, public_id, name)
  values
    ('p____bwidget', 'tmy_______sn', 'Snapshot MySQL Target');
  insert into target_mongodb
    (project_id, public_id, name, ca_certificate, tls_server_name)
  values
    ('p____bwidget', 'tmg_______sn', 'Snapshot MongoDB Target', 'ca mongo', 'mongo.example.com');

  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id, certificate,  endpoint)
  values
    ('p____bwidget', 'tpg_______sn', 's1_____pg___', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1'),
    ('p____bwidget', 'tmy_______sn', 's1_____my___', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1'),
    ('p____bwidget', 'tmg_______sn', 's1_____mg___', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1'),
    ('p____bwidget', 't_________wb', 's1_____tcp__', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1');

  -- a session keeps the settings of the time it was created
  update target_postgres
     set ca_certificate = 'ca after', tls_server_name = 'after.example.com'
   where public_id = 'tpg_______sn';
  select is(ca_certificate,  'ca before')          from session_database_upstream where session_id = 's1_____pg___';
  select is(tls_server_name, 'before.example.com') from session_database_upstream where session_id = 's1_____pg___';

  -- a target without trust settings has none in its sessions
  select is(count(*), 1::bigint) from session_database_upstream
   where session_id = 's1_____my___' and ca_certificate is null and tls_server_name is null;

  select is(count(*), 1::bigint) from session_database_upstream
   where session_id = 's1_____mg___' and ca_certificate = 'ca mongo' and tls_server_name = 'mongo.example.com';

  -- sessions of other target types have no snapshot
  select is(count(*), 0::bigint) from session_database_upstream where session_id = 's1_____tcp__';

  -- the snapshot cannot be changed
  select throws_ok($$update session_database_upstream set ca_certificate = 'x' where session_id = 's1_____pg___'$$,
    '23601', null, 'snapshot CA updated');
  select throws_ok($$update session_database_upstream set tls_server_name = 'x' where session_id = 's1_____pg___'$$,
    '23601', null, 'snapshot server name updated');

  -- it is deleted with the session
  select is(count(*), 1::bigint) from session_database_upstream where session_id = 's1_____pg___';
  delete from session where public_id = 's1_____pg___';
  select is(count(*), 0::bigint) from session_database_upstream where session_id = 's1_____pg___';

  select * from finish();
rollback;
