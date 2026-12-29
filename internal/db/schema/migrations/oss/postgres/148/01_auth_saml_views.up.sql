-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The API can now list SAML auth methods and make one a scope's primary.

  create view saml_auth_method_with_value_obj as
    select m.public_id,
           m.scope_id,
           s.primary_auth_method_id is not null as is_primary_auth_method,
           m.name,
           m.description,
           m.create_time,
           m.update_time,
           m.version,
           m.state,
           m.idp_issuer,
           m.idp_sso_url,
           m.api_url,
           c.certs
      from auth_saml_method m
      left join iam_scope s
        on s.primary_auth_method_id = m.public_id
      left join (
        -- the DER certificates, each in base64 on one line
        select auth_method_id,
               string_agg(translate(encode(certificate, 'base64'), E'\n', ''), '|' order by certificate) as certs
          from auth_saml_certificate
         group by auth_method_id
      ) c
        on c.auth_method_id = m.public_id;

  comment on view saml_auth_method_with_value_obj is
    'saml_auth_method_with_value_obj is a SAML auth method with its certificates and whether it is primary.';

  -- Replaces iam_acct_info and iam_user_acct_info from
  -- 104/01_iam_acct_info_ldap.up.sql, adding SAML accounts, so that a user
  -- whose primary account is a SAML one has a login name, name and email.
  drop view iam_user_acct_info;
  drop view iam_acct_info;

  create view iam_acct_info as
    select aa.iam_user_id,
           oa.subject     as login_name,
           oa.public_id   as primary_account_id,
           oa.full_name   as full_name,
           oa.email       as email
      from iam_scope s,
           auth_account aa,
           auth_oidc_account oa
     where aa.public_id = oa.public_id
       and aa.auth_method_id = s.primary_auth_method_id
     union
    select aa.iam_user_id,
           pa.login_name  as login_name,
           pa.public_id   as primary_account_id,
           ''             as full_name,
           ''             as email
      from iam_scope s,
           auth_account aa,
           auth_password_account pa
     where aa.public_id = pa.public_id
       and aa.auth_method_id = s.primary_auth_method_id
     union
    select aa.iam_user_id,
           la.login_name  as login_name,
           la.public_id   as primary_account_id,
           la.full_name   as full_name,
           la.email       as email
      from iam_scope s,
           auth_account aa,
           auth_ldap_account la
     where aa.public_id = la.public_id
       and aa.auth_method_id = s.primary_auth_method_id
     union
    select aa.iam_user_id,
           sa.subject     as login_name,
           sa.public_id   as primary_account_id,
           sa.full_name   as full_name,
           sa.email       as email
      from iam_scope s,
           auth_account aa,
           auth_saml_account sa
     where aa.public_id = sa.public_id
       and aa.auth_method_id = s.primary_auth_method_id;

  create view iam_user_acct_info as
    select u.public_id,
           u.scope_id,
           u.name,
           u.description,
           u.create_time,
           u.update_time,
           u.version,
           i.primary_account_id,
           i.login_name,
           i.full_name,
           i.email
      from iam_user u
      left outer join iam_acct_info i
        on u.public_id = i.iam_user_id;
commit;
