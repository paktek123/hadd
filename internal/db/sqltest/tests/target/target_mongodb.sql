-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(17);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  -- mongodb
  insert into target_mongodb
    (project_id, public_id, name)
  values
    ('p____bwidget', 'tmg_______wb', 'Big Widget MongoDB Target'),
    ('p____swidget', 'tmg_______ws', 'Small Widget MongoDB Target');

  select is(type,            'mongodb') from target_all_subtypes where public_id = 'tmg_______wb';
  select is(upstream_scheme, '')       from target_all_subtypes where public_id = 'tmg_______wb';
  select is(count(*), 1::bigint)       from target where public_id = 'tmg_______wb';
  select is(session_max_seconds,      28800) from target_mongodb where public_id = 'tmg_______wb';
  select is(session_connection_limit, 1)     from target_mongodb where public_id = 'tmg_______wb';

  prepare duplicate_mongodb_name as
  insert into target_mongodb (project_id, public_id, name)
  values ('p____bwidget', 'tmg_______w2', 'Big Widget MongoDB Target');
  select throws_ok('duplicate_mongodb_name', '23505', null, 'duplicate name in a project succeeded');

  update target_mongodb
     set tls_server_name = 'db.example.com', ca_certificate = 'pem'
   where public_id = 'tmg_______wb';
  select is(tls_server_name, 'db.example.com') from target_all_subtypes where public_id = 'tmg_______wb';
  select is(ca_certificate,  'pem')            from target_all_subtypes where public_id = 'tmg_______wb';

  prepare empty_mongodb_server_name as
  update target_mongodb set tls_server_name = '' where public_id = 'tmg_______wb';
  select throws_ok('empty_mongodb_server_name', '23514', null, 'an empty server name succeeded');

  prepare update_mongodb_project_id as
  update target_mongodb set project_id = 'p____swidget' where public_id = 'tmg_______wb';
  select throws_ok('update_mongodb_project_id', null, null, 'update of project_id succeeded');

  select is(count(*), 1::bigint) from target_mongodb_hst
   where public_id = 'tmg_______wb' and tls_server_name = 'db.example.com' and upper_inf(valid_range);

  delete from target where public_id = 'tmg_______ws';
  select is(count(*), 0::bigint) from target_mongodb where public_id = 'tmg_______ws';
  select is(count(*), 1::bigint) from target_mongodb_deleted where public_id = 'tmg_______ws';
  select is(count(*), 1::bigint) from target_all_subtypes_deleted_view where public_id = 'tmg_______ws';

  -- the warehouse views name the type
  select matches(pg_get_viewdef('whx_host_dimension_source'), 'mongodb target', 'mongodb is missing from the host dimension');
  select matches(pg_get_viewdef('whx_credential_dimension_source'), 'mongodb target', 'mongodb is missing from the credential dimension');

  -- the earlier subtypes are still in the deleted view
  select matches(pg_get_viewdef('target_all_subtypes_deleted_view'), 'target_mysql_deleted', 'mysql left the deleted view');

  select * from finish();
rollback;
