-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Nonces of the review checks already answered (docs/rfc/guardrails.md), so
  -- that no controller answers a copy of one. A row is only needed while the
  -- request it came with is still recent.
  create table guardrail_review_request (
    nonce bytea primary key
      constraint nonce_must_be_32_bytes
        check(octet_length(nonce) = 32),
    expire_time timestamp with time zone not null
  );
  comment on table guardrail_review_request is
    'guardrail_review_request is a table where each row is the nonce of an '
    'answered guardrail review check. Expired rows are deleted.';

  create index guardrail_review_request_expire_time_idx on guardrail_review_request (expire_time);
commit;
