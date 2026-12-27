-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- State a SAML login needs to share between controllers (epic #45). No login
  -- flow writes these tables yet.

  create table auth_saml_request (
    auth_method_id wt_public_id not null
      constraint auth_method_fkey
        references auth_method(public_id)
        on delete cascade
        on update cascade,
    request_id text not null
      constraint request_id_must_not_be_empty
        check(length(request_id) > 0)
      constraint request_id_too_long
        check(octet_length(request_id) <= 256),
    -- digest of the secret held by the browser that started the login
    browser_hash bytea not null
      constraint browser_hash_must_be_sha256
        check(length(browser_hash) = 32),
    expiration_time timestamp with time zone not null,
    primary key(auth_method_id, request_id)
  );
  comment on table auth_saml_request is
    'auth_saml_request is a table where each row is an outstanding SAML authentication request.';

  create table auth_saml_used_assertion (
    auth_method_id wt_public_id not null
      constraint auth_method_fkey
        references auth_method(public_id)
        on delete cascade
        on update cascade,
    assertion_hash bytea not null
      constraint assertion_hash_must_be_sha256
        check(length(assertion_hash) = 32),
    expiration_time timestamp with time zone not null,
    primary key(auth_method_id, assertion_hash)
  );
  comment on table auth_saml_used_assertion is
    'auth_saml_used_assertion is a table where each row is an assertion that cannot be accepted again.';

  create index auth_saml_request_expiration_time_idx on auth_saml_request (expiration_time);
  create index auth_saml_used_assertion_expiration_time_idx on auth_saml_used_assertion (expiration_time);
commit;
