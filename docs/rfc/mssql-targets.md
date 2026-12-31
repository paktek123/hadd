# RFC: SQL Server targets (`mssql`)

Status: Approved by the owner; the decisions are at the end.
Tracking: epic #28, issues #1371 (relay) and #1372 (target type).

## Summary

Add a `mssql` target type whose sessions the worker proxies at the TDS level,
signs in to the server with an injected SQL Server user name and password, and
records each command. It follows [database-targets.md](database-targets.md):
the same extension point, credential rules, audit event, fail-closed rules and
delivery order. This page says what differs for TDS.

## Non-goals

* Windows, Kerberos and Entra ID authentication, to either side.
* TDS 8.0 ("strict" encryption), MARS, bulk load and distributed transactions.
* Masking or blocking by statement. A target or session that requires either
  is refused.
* Azure SQL connections that redirect to another host.

## Client leg

The worker answers the client's PRELOGIN with `ENCRYPT_NOT_SUP`, so the leg
from the database client to `hadd connect` is plain text, as decided for
PostgreSQL and MySQL. The client must be told not to require encryption
(`sqlcmd -No` for the ODBC `sqlcmd`, `-N disable` for the Go one, `Encrypt=no`
in a connection string). The session proxy from the client machine
to the worker is encrypted as usual. MARS is answered as off.

## Server leg

The worker asks for encryption of the whole connection (`ENCRYPT_ON`) and
refuses a server that answers anything but on or required. The TLS handshake
runs inside PRELOGIN packets, as TDS 7.x requires, with TLS 1.2, against the
CA certificate and server name stored on the target. There is no option to
skip verification and nothing about the session is sent before the handshake
succeeds.

## Login

The worker builds its own LOGIN7. From the client it takes the database,
application, host, server and library names, the language, the packet size
(bounded) and the option flags that affect how data is formatted. The user
name and password are discarded and replaced by the injected ones. No feature
extension is requested from the server.

A client login is refused when it asks for integrated authentication, carries
SSPI data, attaches a database file, changes a password, uses TDS before 7.2
or a byte order, character set or float format other than the usual ones.

The server's answer is accepted only when it holds a login acknowledgement,
no error and no routing to another server. On failure the client gets a fixed
"login failed" error, never the server's text.

## Commands

| Client message | Handling |
| --- | --- |
| SQL batch | recorded as `query` |
| RPC `sp_executesql` | recorded as `query`, with the statement's verb |
| RPC `sp_prepare` | recorded as `prepare` |
| RPC `sp_prepexec`, `sp_execute`, other procedures | recorded as `execute` |
| transaction begin, commit, rollback, save | recorded as `query` |
| attention (cancel) | passed on |
| bulk load, distributed transaction, federated token, SSPI, a second login, anything else | the connection ends |

The client login and the sign-in to the server have 30 seconds together.

A message is read whole, up to 16 MiB, and its record is written before any of
it is sent. A failed write ends the session.

The result record says `ok` or `error`, from the status of the last DONE token
of the response. The server's answer is otherwise passed through unread.

## Limits of the audit record

As for the other databases, it is not proof against the user being audited:

* one batch or RPC message can hold many statements or calls, and only the
  first is described;
* an error of an earlier statement in a batch can be reported as `ok` when the
  batch goes on and ends well;
* no error number is recorded;
* `sp_execute` records the verb `execute`, not that of the prepared statement.

## Delivery

1. #1371: the relay, as a library that nothing registers, with a test against a
   real SQL Server.
2. #1372: the protocol context, the worker handler, the target type, API and
   CLI, in one change. Until then creating a `mssql` target fails as unknown.

## Decisions

1. **Changing the logged-in user in SQL.** Decided by the owner: "rely on SQL
   Server permissions, don't filter SQL text". The relay refuses every
   protocol-level way to sign in again, and passes `EXECUTE AS`, `SETUSER` and
   `sp_setapprole` through. Whether they work is decided by the permissions of
   the injected login on the server, which must not be `sysadmin` and should
   hold no `IMPERSONATE` permission. Filtering would not hold, as a batch can
   build and run text (`EXEC('...')`).
2. **Plain text on the client's loopback leg** is accepted, as for PostgreSQL
   and MySQL.
3. **The SQL Server licence in CI.** The test against a real server runs
   Microsoft's container image, which needs its licence terms accepted
   (`ACCEPT_EULA=Y`). The workflow runs only when the repository variable
   `MSSQL_ACCEPT_EULA` is `Y`, which only the owner sets.
