-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(1);

  select is(count(*), 1::bigint, 'guardrail-review is not a grant resource type')
    from iam_grant_resource_enm where name = 'guardrail-review';

  select * from finish();
rollback;
