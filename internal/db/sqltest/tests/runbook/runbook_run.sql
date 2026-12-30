-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(3);

  select has_table('runbook_run');
  select col_is_unique('runbook_run', 'session_id', 'a session can carry two runs');
  select has_trigger('runbook_run', 'immutable_columns', 'a run can be moved to another session');

  select * from finish();
rollback;
