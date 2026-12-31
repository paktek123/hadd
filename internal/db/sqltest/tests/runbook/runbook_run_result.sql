-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(6);

  select has_table('runbook_run_start');
  select has_table('runbook_run_finish');
  select col_is_pk('runbook_run_finish', 'approval_id', 'a run can finish twice');
  select col_has_check('runbook_run_finish', 'outcome');
  select has_trigger('runbook_run_start', 'immutable_columns', 'another worker can take over a run');
  select has_trigger('runbook_run_finish', 'immutable_columns', 'how a run finished can be changed');

  select * from finish();
rollback;
