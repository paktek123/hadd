-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Allow role grants of type=masking-rule, which the stored masking rule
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
          'masking-rule',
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
  values ('masking-rule')
  on conflict (name) do nothing;

  comment on table masking_rule is
    'masking_rule is a table where each row is a stored masking rule owned by a scope. '
    'The masking rule API writes it and the controller reads it for every session.';
commit;
