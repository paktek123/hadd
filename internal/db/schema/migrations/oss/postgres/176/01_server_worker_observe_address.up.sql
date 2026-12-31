-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The listener of a worker on which web browsers watch live sessions
  -- (docs/rfc/live-sessions-web-ui.md). A worker without one has no row.
  create table server_worker_observe_address (
    worker_id wt_public_id primary key
      constraint server_worker_fkey
        references server_worker(public_id)
        on delete cascade
        on update cascade,
    address text not null
      constraint address_must_be_3_to_260_characters
      check(length(address) between 3 and 260)
  );
  comment on table server_worker_observe_address is
    'server_worker_observe_address is the host and port that web browsers use to watch '
    'live sessions of a worker, as the worker last reported it.';
commit;
