-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- A SAML auth method can now be activated. Only an active one logs anyone
  -- in; the login code refuses the others. The values are those of oidc and
  -- ldap auth methods.
  alter table auth_saml_method
    drop constraint state_must_be_inactive,
    add constraint state_must_be_known
      check(state in ('inactive', 'active-private', 'active-public'));
commit;
