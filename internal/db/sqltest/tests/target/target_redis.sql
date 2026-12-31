-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(18);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_redis
    (project_id, public_id, name)
  values
    ('p____bwidget', 'trds______wb', 'Big Widget Redis Target'),
    ('p____swidget', 'trds______ws', 'Small Widget Redis Target');

  select is(type,            'redis') from target_all_subtypes where public_id = 'trds______wb';
  select is(upstream_scheme, '')      from target_all_subtypes where public_id = 'trds______wb';
  select is(count(*), 1::bigint)      from target where public_id = 'trds______wb';

  prepare duplicate_redis_name as
  insert into target_redis (project_id, public_id, name)
  values ('p____bwidget', 'trds______w2', 'Big Widget Redis Target');
  select throws_ok('duplicate_redis_name', '23505', null, 'duplicate name in a project succeeded');

  update target_redis
     set tls_server_name = 'db.example.com', ca_certificate = 'pem'
   where public_id = 'trds______wb';
  select is(tls_server_name, 'db.example.com') from target_all_subtypes where public_id = 'trds______wb';
  select is(ca_certificate,  'pem')            from target_all_subtypes where public_id = 'trds______wb';

  prepare empty_redis_server_name as
  update target_redis set tls_server_name = '' where public_id = 'trds______wb';
  select throws_ok('empty_redis_server_name', '23514', null, 'an empty server name succeeded');

  prepare update_redis_project_id as
  update target_redis set project_id = 'p____swidget' where public_id = 'trds______wb';
  select throws_ok('update_redis_project_id', null, null, 'update of project_id succeeded');

  select is(count(*), 1::bigint) from target_redis_hst
   where public_id = 'trds______wb' and tls_server_name = 'db.example.com' and upper_inf(valid_range);

  -- a session keeps the trust settings of the time it was created
  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id, certificate,  endpoint)
  values
    ('p____bwidget', 'trds______wb', 's1_____redis', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1');
  update target_redis set ca_certificate = 'ca after' where public_id = 'trds______wb';
  select is(ca_certificate,  'pem')            from session_database_upstream where session_id = 's1_____redis';
  select is(tls_server_name, 'db.example.com') from session_database_upstream where session_id = 's1_____redis';

  delete from target where public_id = 'trds______ws';
  select is(count(*), 0::bigint) from target_redis where public_id = 'trds______ws';
  select is(count(*), 1::bigint) from target_redis_deleted where public_id = 'trds______ws';
  select is(count(*), 1::bigint) from target_all_subtypes_deleted_view where public_id = 'trds______ws';

  -- the earlier subtypes are still in the views
  select matches(pg_get_viewdef('target_all_subtypes_deleted_view'), 'target_mysql_deleted', 'mysql left the deleted view');
  select matches(pg_get_viewdef('target_all_subtypes'), 'target_mysql', 'mysql left the target view');
  select matches(pg_get_viewdef('target_all_subtypes_deleted_view'), 'target_mongodb_deleted', 'mongodb left the deleted view');
  select matches(pg_get_viewdef('target_all_subtypes'), 'target_mongodb', 'mongodb left the target view');

  select * from finish();
rollback;
