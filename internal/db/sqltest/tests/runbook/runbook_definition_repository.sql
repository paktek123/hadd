-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(4);

  select wtt_load('widgets', 'iam', 'kms');

  select has_column('runbook_definition', 'source_repository');

  insert into runbook_definition
    (public_id, scope_id, name, interpreter, source_commit_sha, script_path, script_sha256, source_repository)
  values
    ('rb_______01', 'p____bwidget', 'verified', 'sh', repeat('a', 40), 'a.sh', repeat('b', 64), 'ops-scripts');
  select is(source_repository, 'ops-scripts') from runbook_definition where public_id = 'rb_______01';

  prepare url_repository as
  insert into runbook_definition (public_id, scope_id, name, interpreter, source_commit_sha, script_path, script_sha256, source_repository)
  values ('rb_______02', 'p____bwidget', 'url', 'sh', repeat('a', 40), 'a.sh', '', 'https://example.com/r.git');
  select throws_ok('url_repository', '23514', null, 'a url was accepted as a repository');

  prepare empty_repository as
  insert into runbook_definition (public_id, scope_id, name, interpreter, source_commit_sha, script_path, script_sha256, source_repository)
  values ('rb_______03', 'p____bwidget', 'empty', 'sh', repeat('a', 40), 'a.sh', '', '');
  select throws_ok('empty_repository', '23514', null, 'an empty repository was accepted');

  select * from finish();
rollback;
