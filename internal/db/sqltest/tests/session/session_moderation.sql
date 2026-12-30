-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(6);

  select has_trigger('session', 'snapshot_moderation_requirement');
  select has_trigger('session_connection', 'require_attached_moderator');

  insert into server_worker (public_id, scope_id, type)
  values ('w_moderation__', 'global', 'pki'), ('w_elsewhere___', 'global', 'pki');
  insert into session_moderation (session_id) values ('s1_____clare');

  prepare moderated_connection as
    insert into session_connection (public_id, session_id, worker_id)
    values ('sc_moderated', 's1_____clare', (select worker_id from session_moderation where session_id = 's1_____clare'));
  select throws_ok('moderated_connection', '23514', null, 'no connection without a moderator');

  update session_moderation
     set worker_id = 'w_moderation__',
         moderator_until = now() - interval '1 second'
   where session_id = 's1_____clare';
  select throws_ok('moderated_connection', '23514', null, 'no connection once the moderator is gone');

  update session_moderation
     set moderator_until = now() + interval '1 minute'
   where session_id = 's1_____clare';
  prepare other_worker_connection as
    insert into session_connection (public_id, session_id, worker_id)
    values ('sc_elsewhere', 's1_____clare', 'w_elsewhere___');
  select throws_ok('other_worker_connection', '23514', null, 'no connection on another worker');
  select lives_ok('moderated_connection', 'a connection while a moderator is attached');

  select * from finish();
rollback;
