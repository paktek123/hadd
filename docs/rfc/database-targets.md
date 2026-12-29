# RFC: Database protocol targets (`postgres`, `mysql`)

Status: Approved for building by the owner on 2026-12-27 (#28).
Tracking: epic #28, issue #29.
Implemented by: #30, #31, #32, #33 (none started).

## Summary

Add `postgres` and `mysql` target subtypes whose sessions the worker proxies at
the wire-protocol level, so that it can inject the database credential and
record what was run without the client ever seeing the password. Today a
database is reached through a `tcp` target, where the worker copies bytes and
the client needs the credential.

## Non-goals

* MSSQL, MongoDB and Redis. The extension point below is meant for them.
* Masking or blocking by statement. That belongs to the data masking and
  guardrails epics and needs its own design for database protocols.
* Connection pooling or multiplexing.

## Extension point

A protocol is added by the same four pieces each time. Nothing is generic
across database protocols beyond them.

1. A target subtype registered with `internal/target` (`registry.go`), with its
   own store message, default port and credential source rules.
2. A per-connection protocol context message that the controller returns from
   `AuthorizeConnection`, as the kubernetes target does
   (`internal/daemon/cluster/handlers`). It carries the injected credential and
   the upstream trust settings to the worker only.
3. A worker handler package under `internal/daemon/worker/proxy/<protocol>`
   that registers a `proxy.Handler`.
4. An audit event shape shared by all database protocols (below).

A session whose target subtype needs a handler that the worker does not have
must be refused. It must never fall back to the `tcp` handler.

## Connection flow

1. `boundary connect` opens a local listener. The database client connects to
   it in plain text; the leg from the client machine to the worker is the
   existing session proxy, which is already encrypted and authorized.
2. The worker answers the client's startup. A request for TLS on this leg is
   declined, so the client must be told to use it without TLS
   (`sslmode=disable`, `--ssl-mode=DISABLED`). The worker asks for no password:
   the session authorization has already authenticated the user.
3. The worker dials the database with TLS, verifies the certificate chain and
   name against the CA and server name stored on the target, and authenticates
   with the injected credential.
4. Only after upstream authentication succeeds does the worker report success
   to the client and start relaying messages.
5. On session end, cancel or expiry the worker closes both legs and discards
   the credential.

Trust follows the kubernetes target: the CA certificate and server name are
target attributes, there is no trust-on-first-use and no option to skip
verification. A target without them cannot use injection.

## Credentials

Injection accepts `username_password` credentials (static, or from a Vault
generic library that yields that shape). Other credential types are refused when
the source is added to the target.

## Protocol rules

PostgreSQL:

* The `user` of the client's startup message is replaced by the injected user
  name. The `database` is passed through. Other startup parameters are limited
  to an allow-list; `replication` is refused.
* Upstream authentication prefers SCRAM-SHA-256. MD5 and cleartext password
  requests are answered only on the verified TLS connection.
* The worker gives the client its own cancel key and maps a cancel request to
  the upstream key of the same session. A cancel key from another session is
  ignored.

MySQL:

* The client's user name and authentication data are discarded and replaced.
* Upstream authentication supports `caching_sha2_password` and
  `mysql_native_password`.
* The `CLIENT_LOCAL_FILES` capability is cleared, so `LOAD DATA LOCAL` cannot
  read files from the client.
* `COM_CHANGE_USER` is refused.

Every length field read from either side is bounded before memory is
allocated. A message the worker cannot parse ends the connection.

## Query audit

One event per statement or protocol command, emitted by the worker:

| Field | Content |
| --- | --- |
| session id, connection id | identifiers |
| protocol | `postgres` or `mysql` |
| command | protocol message kind, such as `query` or `execute` |
| statement verb | first keyword, from a fixed list, otherwise `other` |
| statement bytes | length only |
| outcome | `sent`, then `ok` or `error` with the database error code |

Statement text, parameter values, result rows and database error messages are
not included, because they routinely contain personal data and secrets.
Capturing full statements belongs to session recording, which encrypts them and
gates playback.

A statement does not reach the database before a `sent` record of it has been
written; if that write fails, the session ends and the statement is not
forwarded. The result is recorded in a second event.

## Delivery order

Nothing may be accepted before it is enforced:

1. Worker handler and protocol parsing as a library with fakes.
2. Controller: protocol context with the injected credential.
3. Target subtype, API and CLI, in the same change that registers the handler.
   Until then creating the subtype fails as unknown.

## Failure modes

All of these end the connection, with a fixed message to the client and no
credential or statement text in any log: no handler for the subtype, missing or
invalid trust settings, TLS verification failure, upstream authentication
failure, an unsupported authentication method, a malformed message.

## Security decisions

Answered by the owner on 2026-12-27 (#28).

1. Plain text on the client's loopback leg is acceptable.
2. Restricting which databases a session may open is deferred.
3. A failed query audit write ends the session, and an operator cannot turn
   that off. A statement must therefore not reach the database before a record
   of it has been written, including on a connection opened while the audit
   sink is unavailable.

The query audit record is not proof against the user being audited: SQL inside
a function can redefine a prepared statement, so the verb of a later execution
can be wrong, and only the first verb of a multi-statement query is kept.

## Audit events disabled

Decided by the owner on 2026-12-27. Query records are written as audit events.
When audit events are disabled, `postgres` and `mysql` sessions are refused. An
operator can allow them with an explicit configuration setting, off by default;
their statements are then not recorded. The setting is not accepted until the
worker enforces it. With audit events enabled, a failed write ends the session,
whatever the setting.

A write to a network sink succeeds when the event is queued
([event sinks](../event-sinks.md)), so a failure to deliver it later does not
end a session. A file or stderr sink reports a failed write.
