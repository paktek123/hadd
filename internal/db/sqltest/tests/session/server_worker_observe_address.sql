-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(4);

  select has_table('server_worker_observe_address');
  select fk_ok('server_worker_observe_address', 'worker_id', 'server_worker', 'public_id');

  prepare short_address as
    insert into server_worker_observe_address (worker_id, address) values ('w_none_______', 'a');
  select throws_ok('short_address', '23514', null, 'an address is a host and a port');

  prepare unknown_worker as
    insert into server_worker_observe_address (worker_id, address) values ('w_none_______', 'worker:9203');
  select throws_ok('unknown_worker', '23503', null, 'the worker must exist');

  select * from finish();
rollback;
