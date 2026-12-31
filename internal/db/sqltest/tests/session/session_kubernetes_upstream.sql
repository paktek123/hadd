-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(6);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_kubernetes
    (project_id, public_id, name)
  values
    ('p____bwidget', 'tkube_____sn', 'Snapshot Kubernetes Target');

  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id, certificate,  endpoint)
  values
    ('p____bwidget', 'tkube_____sn', 's1_____kube_', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1'),
    ('p____bwidget', 't_________wb', 's1_____tcp__', 'u_____walter', 'tok___walter', 'abc'::bytea, 'ep1');

  -- a session of a target with no injected source is relayed
  select is(injects_credential, false) from session_kubernetes_upstream where session_id = 's1_____kube_';

  -- sessions of other target types have no snapshot
  select is(count(*), 0::bigint) from session_kubernetes_upstream where session_id = 's1_____tcp__';

  -- the snapshot cannot be changed
  select throws_ok($$update session_kubernetes_upstream set injects_credential = true where session_id = 's1_____kube_'$$,
    '23601', null, 'snapshot credential flag updated');

  -- it is deleted with the session
  select is(count(*), 1::bigint) from session_kubernetes_upstream where session_id = 's1_____kube_';
  delete from session where public_id = 's1_____kube_';
  select is(count(*), 0::bigint) from session_kubernetes_upstream where session_id = 's1_____kube_';

  select has_trigger('session', 'insert_session_kubernetes_upstream', 'the database takes the snapshot');

  select * from finish();
rollback;
