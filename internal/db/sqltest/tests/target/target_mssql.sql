-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(16);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  -- mssql
  insert into target_mssql
    (project_id, public_id, name)
  values
    ('p____bwidget', 'tms_______wb', 'Big Widget SQL Server Target'),
    ('p____swidget', 'tms_______ws', 'Small Widget SQL Server Target');

  select is(type,            'mssql') from target_all_subtypes where public_id = 'tms_______wb';
  select is(upstream_scheme, '')       from target_all_subtypes where public_id = 'tms_______wb';
  select is(count(*), 1::bigint)       from target where public_id = 'tms_______wb';
  select is(session_max_seconds,      28800) from target_mssql where public_id = 'tms_______wb';
  select is(session_connection_limit, 1)     from target_mssql where public_id = 'tms_______wb';

  prepare duplicate_mssql_name as
  insert into target_mssql (project_id, public_id, name)
  values ('p____bwidget', 'tms_______w2', 'Big Widget SQL Server Target');
  select throws_ok('duplicate_mssql_name', '23505', null, 'duplicate name in a project succeeded');

  update target_mssql
     set tls_server_name = 'db.example.com', ca_certificate = 'pem'
   where public_id = 'tms_______wb';
  select is(tls_server_name, 'db.example.com') from target_all_subtypes where public_id = 'tms_______wb';
  select is(ca_certificate,  'pem')            from target_all_subtypes where public_id = 'tms_______wb';

  prepare empty_mssql_server_name as
  update target_mssql set tls_server_name = '' where public_id = 'tms_______wb';
  select throws_ok('empty_mssql_server_name', '23514', null, 'an empty server name succeeded');

  prepare update_mssql_project_id as
  update target_mssql set project_id = 'p____swidget' where public_id = 'tms_______wb';
  select throws_ok('update_mssql_project_id', null, null, 'update of project_id succeeded');

  select is(count(*), 1::bigint) from target_mssql_hst
   where public_id = 'tms_______wb' and tls_server_name = 'db.example.com' and upper_inf(valid_range);

  delete from target where public_id = 'tms_______ws';
  select is(count(*), 0::bigint) from target_mssql where public_id = 'tms_______ws';
  select is(count(*), 1::bigint) from target_mssql_deleted where public_id = 'tms_______ws';
  select is(count(*), 1::bigint) from target_all_subtypes_deleted_view where public_id = 'tms_______ws';

  -- the earlier subtypes are still in the deleted view
  select matches(pg_get_viewdef('target_all_subtypes_deleted_view'), 'target_mysql_deleted', 'mysql left the deleted view');

  -- a session keeps the trust settings of the time it was created
  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id, certificate,  endpoint)
  values
    ('p____bwidget', 'tms_______wb', 's1_____ms___', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1');
  update target_mssql set tls_server_name = 'after.example.com' where public_id = 'tms_______wb';
  select is(tls_server_name, 'db.example.com') from session_database_upstream where session_id = 's1_____ms___';

  select * from finish();
rollback;
