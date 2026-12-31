# RFC: Redis targets (`redis`)

Status: built (#1374, #1375), under the database targets epic #28.
It extends [database protocol targets](database-targets.md), which covers the
pieces a protocol adds, the connection flow, TLS trust, injected credentials,
the query audit and the owner's security decisions. Only what differs for Redis
is here.

## Connection

The client talks to the local listener in plain text and does not authenticate.
The worker dials the server with TLS (1.2 or later), verifies it against the CA
certificate and server name of the target, and signs in with `AUTH <user>
<password>` from the injected `username_password` credential. A server protected
by `requirepass` only takes the user name `default`. Nothing from the client is
passed on until the server has accepted the sign-in.

## Protocol rules

* The client sends RESP arrays of bulk strings, as every Redis client library
  and `redis-cli` do. Inline commands and anything else end the connection. A
  command is at most 16 MiB and 65536 arguments, and is sent to the server
  re-encoded from what the worker parsed.
* Both RESP2 and RESP3 replies are passed on. `HELLO` may choose the version
  and set a client name. `HELLO` with `AUTH` is refused.
* Commands are on an allow-list (`internal/dbaudit/rediscommand`): the data
  commands of the core types, transactions, `PUBLISH` and a few read-only
  connection commands. A command that is not listed gets a fixed error and does
  not reach the server. That covers `AUTH` and `RESET`, which change the signed
  in user; the administrative commands, including `CONFIG` and `ACL` (except
  `ACL WHOAMI` and `ACL CAT`), which can reveal or change passwords; `MONITOR`,
  replication and `MIGRATE`; and module commands.
* `FLUSHALL`, `FLUSHDB` and `RESTORE` are not listed, see the open question
  below.
* Commands that turn off the one reply per command rule are not listed:
  subscribing, `CLIENT REPLY` and `CLIENT TRACKING`.
* A command refused inside `MULTI` also ends the connection, so that the rest
  of the transaction is never run without it.
* A push message or a streamed reply from the server ends the connection.

## Audit

The shared query audit record, with protocol `redis` and command `command`.
The statement verb is the name of the command from the allow-list (`get`,
`client setname`), otherwise `other`; keys and arguments are never recorded.
`statement_bytes` is the length of the encoded command. The outcome is `sent`,
then `ok` or `error` with the error prefix when it is one of a fixed list, or a
single `refused` record. A command is not sent before its `sent` record is
written, and a failed write ends the session. A transaction's commands are
recorded as they are queued; an error inside the `EXEC` reply is not.

## Masking and guardrails

The relay applies neither. A `redis` session that is delivered any masking or
guardrail rule set is refused.

## Delivery order

1. This design, the relay and the audit record (#1374).
2. The `redis` target type, controller context, worker handler, API, CLI and
   docs, in one change (#1375). Until then no target accepts Redis.

## Security decisions

Answered by the owner on 2026-12-30 (#28): refuse scripts, and always refuse
administrative commands. No operator setting allows either.

1. **Lua scripts and functions** (`EVAL`, `EVALSHA`, `FCALL`, `SCRIPT`,
   `FUNCTION`) are refused: what a script runs is not audited command by
   command, and a script can reach commands the relay refuses. Applications and
   tools that need scripts do not work through a `redis` target.
2. **Administrative commands** are refused for every session. `ACL WHOAMI` and
   `ACL CAT` stay allowed. Use a `tcp` target for server administration.

## Open question

Should `FLUSHALL`, `FLUSHDB` and `RESTORE` be allowed? Redis classes them as
dangerous rather than administrative. They are refused until the owner decides.

The relay limits what a session sends through it. It does not replace the
server's own ACL: give the injected user only the commands and keys it needs.
