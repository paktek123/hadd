-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Storage for SAML auth methods and accounts (epic #45). Nothing in the
  -- product creates a saml auth method or logs in with one.

  create table auth_saml_method (
    public_id wt_public_id primary key,
    scope_id wt_scope_id not null,
    name wt_name,
    description wt_description,
    -- a saml method cannot be made active: there is no login flow. A later
    -- migration widens this together with the code that enforces it.
    state text not null default 'inactive'
      constraint state_must_be_inactive
        check(state = 'inactive'),
    -- the identity provider's entity id
    idp_issuer text not null
      constraint idp_issuer_must_not_be_empty
        check(length(trim(idp_issuer)) > 0)
      constraint idp_issuer_too_long
        check(octet_length(idp_issuer) <= 1024),
    idp_sso_url text not null
      constraint idp_sso_url_must_be_https
        check(idp_sso_url ~ '^https://[^/]'),
    -- the public https address the service provider URLs are built from
    api_url text not null
      constraint api_url_must_be_https
        check(api_url ~ '^https://[^/]'),
    create_time wt_timestamp,
    constraint auth_method_fkey
      foreign key (scope_id, public_id)
      references auth_method(scope_id, public_id)
      on delete cascade
      on update cascade,
    constraint auth_saml_method_scope_id_name_uq unique(scope_id, name),
    constraint auth_saml_method_scope_id_public_id_uq unique(scope_id, public_id)
  );
  comment on table auth_saml_method is
    'auth_saml_method is a table where each row is a SAML auth method.';

  create trigger insert_auth_method_subtype before insert on auth_saml_method
    for each row execute procedure insert_auth_method_subtype();
  create trigger delete_auth_method_subtype after delete on auth_saml_method
    for each row execute procedure delete_auth_method_subtype();
  create trigger update_auth_method_subtype before update on auth_saml_method
    for each row execute procedure update_auth_method_subtype();
  create trigger immutable_columns before update on auth_saml_method
    for each row execute procedure immutable_columns('public_id', 'scope_id', 'create_time');
  create trigger default_create_time_column before insert on auth_saml_method
    for each row execute procedure default_create_time();

  -- The only certificates a signature may be verified with.
  create table auth_saml_certificate (
    auth_method_id wt_public_id not null
      constraint auth_saml_method_fkey
        references auth_saml_method(public_id)
        on delete cascade
        on update cascade,
    certificate bytea not null
      constraint certificate_must_not_be_empty
        check(length(certificate) > 0),
    primary key(auth_method_id, certificate)
  );
  comment on table auth_saml_certificate is
    'auth_saml_certificate is a table where each row is a trusted IdP signing certificate in DER form.';

  create table auth_saml_account (
    public_id wt_public_id primary key,
    auth_method_id wt_public_id not null,
    -- set by the insert trigger, so not of type wt_scope_id
    scope_id text not null,
    issuer text not null
      constraint issuer_must_not_be_empty
        check(length(issuer) > 0),
    -- the persistent NameID
    subject text not null
      constraint subject_must_not_be_empty
        check(length(subject) > 0)
      constraint subject_too_long
        check(octet_length(subject) <= 512),
    email wt_email,
    full_name wt_full_name,
    create_time wt_timestamp,
    constraint auth_saml_method_fkey
      foreign key (scope_id, auth_method_id)
      references auth_saml_method(scope_id, public_id)
      on delete cascade
      on update cascade,
    constraint auth_account_fkey
      foreign key (scope_id, auth_method_id, public_id)
      references auth_account(scope_id, auth_method_id, public_id)
      on delete cascade
      on update cascade,
    constraint auth_saml_account_auth_method_id_issuer_subject_uq
      unique(auth_method_id, issuer, subject)
  );
  comment on table auth_saml_account is
    'auth_saml_account is a table where each row is a subtype of auth_account for a SAML subject.';

  create trigger insert_auth_account_subtype before insert on auth_saml_account
    for each row execute procedure insert_auth_account_subtype();
  create trigger delete_auth_account_subtype after delete on auth_saml_account
    for each row execute procedure delete_auth_account_subtype();
  create trigger immutable_columns before update on auth_saml_account
    for each row execute procedure immutable_columns('public_id', 'auth_method_id', 'scope_id', 'issuer', 'subject', 'create_time');
  create trigger default_create_time_column before insert on auth_saml_account
    for each row execute procedure default_create_time();
commit;
