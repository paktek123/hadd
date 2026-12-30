-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Stored masking rules. It mirrors masking.Rule. The controller reads this
  -- table when it builds the rule sets of a session. Nothing writes it yet, and
  -- no permission or grant resource is added here.

  create table masking_rule (
    public_id wt_public_id primary key,
    scope_id wt_scope_id not null
      constraint iam_scope_fkey
        references iam_scope(public_id)
        on delete cascade
        on update cascade,
    name text not null default ''
      constraint name_must_be_at_most_256_bytes
        check(octet_length(name) <= 256),
    description text not null default ''
      constraint description_must_be_at_most_1024_bytes
        check(octet_length(description) <= 1024),
    detector text not null
      constraint detector_must_be_known
        check(detector in ('credit_card', 'iban', 'email', 'aws_access_key', 'jwt',
                           'private_key', 'github_token', 'slack_token', 'us_ssn', 'regex')),
    -- 512 is masking.DefaultMaxRegexLen, which is what a worker accepts
    regex text not null default ''
      constraint regex_must_be_at_most_512_bytes
        check(octet_length(regex) <= 512),
    -- 128 is masking.DefaultMaxReplaceLen
    replacement text not null default ''
      constraint replacement_must_be_at_most_128_bytes
        check(octet_length(replacement) <= 128),
    -- empty selectors match nothing
    all_targets boolean not null default false,
    target_ids text[] not null default '{}',
    selector_scope_ids text[] not null default '{}',
    role_ids text[] not null default '{}',
    principal_ids text[] not null default '{}',
    enabled boolean not null,
    create_time wt_timestamp,
    update_time wt_timestamp,
    version wt_version,
    constraint regex_is_set_only_for_the_regex_detector
      check((detector = 'regex') = (regex <> ''))
  );
  comment on table masking_rule is
    'masking_rule is a table where each row is a stored masking rule owned by a scope. '
    'Nothing creates these rows yet.';

  create index masking_rule_scope_id_idx on masking_rule (scope_id);

  create trigger immutable_columns before update on masking_rule
    for each row execute procedure immutable_columns('public_id', 'scope_id', 'create_time');

  create trigger update_version_column after update on masking_rule
    for each row execute procedure update_version_column();

  create trigger update_time_column before update on masking_rule
    for each row execute procedure update_time_column();

  create trigger default_create_time_column before insert on masking_rule
    for each row execute procedure default_create_time();

  insert into oplog_ticket
    (name,           version)
  values
    ('masking_rule', 1)
  on conflict do nothing;
commit;
