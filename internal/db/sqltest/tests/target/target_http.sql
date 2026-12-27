-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(20);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  -- a valid insert shows up in target and in target_all_subtypes
  insert into target_http
    (project_id, public_id, name)
  values
    ('p____bwidget', 'thttp_____wb', 'Big Widget HTTP Target'),
    ('p____swidget', 'thttp_____ws', 'Small Widget HTTP Target');

  select is(type,            'http')  from target_all_subtypes where public_id = 'thttp_____wb';
  select is(upstream_scheme, 'https') from target_all_subtypes where public_id = 'thttp_____wb';
  select is(upstream_scheme, '')      from target_all_subtypes where public_id = 't_________wb';
  select is(count(*), 1::bigint)      from target where public_id = 'thttp_____wb';

  -- defaults
  select is(session_max_seconds,      28800) from target_http where public_id = 'thttp_____wb';
  select is(session_connection_limit, 1)     from target_http where public_id = 'thttp_____wb';

  prepare duplicate_name as
  insert into target_http (project_id, public_id, name)
  values ('p____bwidget', 'thttp_____w2', 'Big Widget HTTP Target');
  select throws_ok('duplicate_name', '23505', null, 'duplicate name in a project succeeded');

  prepare bad_scheme as
  update target_http set upstream_scheme = 'ftp' where public_id = 'thttp_____wb';
  select throws_ok('bad_scheme', '23514', null, 'an unknown scheme succeeded');

  update target_http
     set tls_server_name = 'app.example.com', ca_certificate = 'pem'
   where public_id = 'thttp_____wb';
  select is(tls_server_name, 'app.example.com') from target_all_subtypes where public_id = 'thttp_____wb';
  select is(ca_certificate,  'pem')             from target_all_subtypes where public_id = 'thttp_____wb';

  -- TLS settings have no effect over http, so they are refused
  prepare http_with_tls as
  update target_http set upstream_scheme = 'http' where public_id = 'thttp_____wb';
  select throws_ok('http_with_tls', '23514', null, 'TLS settings over http succeeded');

  prepare http_with_ca as
  update target_http set upstream_scheme = 'http', ca_certificate = 'pem' where public_id = 'thttp_____ws';
  select throws_ok('http_with_ca', '23514', null, 'a CA bundle over http succeeded');

  prepare empty_server_name as
  update target_http set tls_server_name = '' where public_id = 'thttp_____wb';
  select throws_ok('empty_server_name', '23514', null, 'an empty server name succeeded');

  -- immutable columns
  prepare update_project_id as
  update target_http set project_id = 'p____swidget' where public_id = 'thttp_____wb';
  select throws_ok('update_project_id', null, null, 'update of project_id succeeded');

  -- history carries the new columns
  select is(count(*), 1::bigint) from target_http_hst
   where public_id = 'thttp_____wb' and tls_server_name = 'app.example.com' and upper_inf(valid_range);

  -- deleting the target cascades and records the deletion
  delete from target where public_id = 'thttp_____ws';
  select is(count(*), 0::bigint) from target_http where public_id = 'thttp_____ws';
  select is(count(*), 1::bigint) from target_http_deleted where public_id = 'thttp_____ws';
  select is(count(*), 1::bigint) from target_all_subtypes_deleted_view where public_id = 'thttp_____ws';

  -- the other subtypes are still in the deleted view
  select matches(pg_get_viewdef('target_all_subtypes_deleted_view'), 'target_kubernetes_deleted', 'kubernetes left the deleted view');

  select * from finish();
rollback;
