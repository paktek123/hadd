-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(29);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  -- postgres
  insert into target_postgres
    (project_id, public_id, name)
  values
    ('p____bwidget', 'tpg_______wb', 'Big Widget Postgres Target'),
    ('p____swidget', 'tpg_______ws', 'Small Widget Postgres Target');

  select is(type,            'postgres') from target_all_subtypes where public_id = 'tpg_______wb';
  select is(upstream_scheme, '')       from target_all_subtypes where public_id = 'tpg_______wb';
  select is(count(*), 1::bigint)       from target where public_id = 'tpg_______wb';
  select is(session_max_seconds,      28800) from target_postgres where public_id = 'tpg_______wb';
  select is(session_connection_limit, 1)     from target_postgres where public_id = 'tpg_______wb';

  prepare duplicate_postgres_name as
  insert into target_postgres (project_id, public_id, name)
  values ('p____bwidget', 'tpg_______w2', 'Big Widget Postgres Target');
  select throws_ok('duplicate_postgres_name', '23505', null, 'duplicate name in a project succeeded');

  update target_postgres
     set tls_server_name = 'db.example.com', ca_certificate = 'pem'
   where public_id = 'tpg_______wb';
  select is(tls_server_name, 'db.example.com') from target_all_subtypes where public_id = 'tpg_______wb';
  select is(ca_certificate,  'pem')            from target_all_subtypes where public_id = 'tpg_______wb';

  prepare empty_postgres_server_name as
  update target_postgres set tls_server_name = '' where public_id = 'tpg_______wb';
  select throws_ok('empty_postgres_server_name', '23514', null, 'an empty server name succeeded');

  prepare update_postgres_project_id as
  update target_postgres set project_id = 'p____swidget' where public_id = 'tpg_______wb';
  select throws_ok('update_postgres_project_id', null, null, 'update of project_id succeeded');

  select is(count(*), 1::bigint) from target_postgres_hst
   where public_id = 'tpg_______wb' and tls_server_name = 'db.example.com' and upper_inf(valid_range);

  delete from target where public_id = 'tpg_______ws';
  select is(count(*), 0::bigint) from target_postgres where public_id = 'tpg_______ws';
  select is(count(*), 1::bigint) from target_postgres_deleted where public_id = 'tpg_______ws';
  select is(count(*), 1::bigint) from target_all_subtypes_deleted_view where public_id = 'tpg_______ws';

  -- mysql
  insert into target_mysql
    (project_id, public_id, name)
  values
    ('p____bwidget', 'tmy_______wb', 'Big Widget MySQL Target'),
    ('p____swidget', 'tmy_______ws', 'Small Widget MySQL Target');

  select is(type,            'mysql') from target_all_subtypes where public_id = 'tmy_______wb';
  select is(upstream_scheme, '')       from target_all_subtypes where public_id = 'tmy_______wb';
  select is(count(*), 1::bigint)       from target where public_id = 'tmy_______wb';
  select is(session_max_seconds,      28800) from target_mysql where public_id = 'tmy_______wb';
  select is(session_connection_limit, 1)     from target_mysql where public_id = 'tmy_______wb';

  prepare duplicate_mysql_name as
  insert into target_mysql (project_id, public_id, name)
  values ('p____bwidget', 'tmy_______w2', 'Big Widget MySQL Target');
  select throws_ok('duplicate_mysql_name', '23505', null, 'duplicate name in a project succeeded');

  update target_mysql
     set tls_server_name = 'db.example.com', ca_certificate = 'pem'
   where public_id = 'tmy_______wb';
  select is(tls_server_name, 'db.example.com') from target_all_subtypes where public_id = 'tmy_______wb';
  select is(ca_certificate,  'pem')            from target_all_subtypes where public_id = 'tmy_______wb';

  prepare empty_mysql_server_name as
  update target_mysql set tls_server_name = '' where public_id = 'tmy_______wb';
  select throws_ok('empty_mysql_server_name', '23514', null, 'an empty server name succeeded');

  prepare update_mysql_project_id as
  update target_mysql set project_id = 'p____swidget' where public_id = 'tmy_______wb';
  select throws_ok('update_mysql_project_id', null, null, 'update of project_id succeeded');

  select is(count(*), 1::bigint) from target_mysql_hst
   where public_id = 'tmy_______wb' and tls_server_name = 'db.example.com' and upper_inf(valid_range);

  delete from target where public_id = 'tmy_______ws';
  select is(count(*), 0::bigint) from target_mysql where public_id = 'tmy_______ws';
  select is(count(*), 1::bigint) from target_mysql_deleted where public_id = 'tmy_______ws';
  select is(count(*), 1::bigint) from target_all_subtypes_deleted_view where public_id = 'tmy_______ws';

  -- the earlier subtypes are still in the deleted view
  select matches(pg_get_viewdef('target_all_subtypes_deleted_view'), 'target_http_deleted', 'http left the deleted view');

  select * from finish();
rollback;
