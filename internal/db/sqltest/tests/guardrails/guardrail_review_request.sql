-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(5);

  insert into guardrail_review_request (nonce, expire_time)
  values (decode(repeat('ab', 32), 'hex'), now() + interval '3 minutes');
  select is(count(*), 1::bigint, 'nonce was not recorded') from guardrail_review_request;

  prepare replayed as
  insert into guardrail_review_request (nonce, expire_time)
  values (decode(repeat('ab', 32), 'hex'), now() + interval '3 minutes');
  select throws_ok('replayed', '23505', null, 'a nonce was recorded twice');

  prepare short_nonce as
  insert into guardrail_review_request (nonce, expire_time)
  values (decode(repeat('ab', 31), 'hex'), now());
  select throws_ok('short_nonce', '23514', null, 'a short nonce was recorded');

  prepare long_nonce as
  insert into guardrail_review_request (nonce, expire_time)
  values (decode(repeat('ab', 33), 'hex'), now());
  select throws_ok('long_nonce', '23514', null, 'a long nonce was recorded');

  prepare no_expiry as
  insert into guardrail_review_request (nonce) values (decode(repeat('cd', 32), 'hex'));
  select throws_ok('no_expiry', '23502', null, 'a nonce without an expiry was recorded');

  select * from finish();
rollback;
