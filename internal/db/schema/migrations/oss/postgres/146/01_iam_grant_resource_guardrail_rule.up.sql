-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Allow role grants of type=guardrail-rule, which the stored guardrail rule
  -- API authorizes with. type=* never covers it (internal/perms).
  alter table iam_grant_resource_enm
    drop constraint only_predefined_resource_types_allowed;
  alter table iam_grant_resource_enm
    add constraint only_predefined_resource_types_allowed
      check(
        name in (
          '*',
          'access-request',
          'alias',
          'auth-method',
          'auth-token',
          'account',
          'billing',
          'controller',
          'credential',
          'credential-library',
          'credential-store',
          'group',
          'guardrail-rule',
          'host',
          'host-catalog',
          'host-set',
          'managed-group',
          'policy',
          'role',
          'runbook',
          'scope',
          'session',
          'session-recording',
          'storage-bucket',
          'target',
          'unknown',
          'user',
          'worker'
        )
      );

  insert into iam_grant_resource_enm (name)
  values ('guardrail-rule')
  on conflict (name) do nothing;
commit;
