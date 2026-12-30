-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(2);

  select is(count(*)::int, 1) from iam_grant_resource_enm where name = 'masking-rule';
  select is(count(*)::int, 1) from iam_grant_resource_enm where name = 'guardrail-rule';

  select * from finish();
rollback;
