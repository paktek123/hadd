-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;

  -- A token says what its holder may be on the session, so that a token issued
  -- to watch never counts as one issued to moderate.
  alter table session_observation_token
    add column role text not null default 'observe'
      constraint role_is_known
        check (role in ('observe', 'moderate'));

commit;
