-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The operator's identifier of the repository a definition's script was
  -- verified from (a runbook_repository block of the controller
  -- configuration). Null on an unverified definition.
  alter table runbook_definition
    add column source_repository text
      constraint source_repository_must_be_an_identifier
        check(source_repository ~ '^[a-z0-9][a-z0-9_-]{0,63}$');
commit;
