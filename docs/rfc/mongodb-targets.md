# RFC: MongoDB targets (`mongodb`)

Status: built. See [database targets](../database-targets.md) for how to use a
`mongodb` target.
Tracking: epic #28, issues #1376 and #1377.

## Summary

A `mongodb` target lets the worker sign in to a MongoDB server with an injected
user name and password, so the user never sees it, and record each command. It
follows [database protocol targets](database-targets.md): the same extension
point, session input, trust settings and audit handling. This page covers what
is different for MongoDB.

## Non-goals

* Restricting which databases or collections a session may use. The roles of the
  injected user decide that.
* Masking or blocking by the content of a command. A session whose target has a
  guardrail or masking rule set is refused.
* Replica set discovery, transactions, compression and authentication methods
  other than SCRAM-SHA-256.

## Connection

1. The client connects to the local listener with no TLS and no credential, to
   one server: `mongodb://127.0.0.1:<port>/<database>?directConnection=true`.
2. The worker dials the server with TLS from the first byte, verifies the chain
   and name against the CA certificate and server name of the target, and signs
   in with SCRAM-SHA-256. The user must be defined in the `admin` database. The
   server must prove it knows the password too. MongoDB 4.4 or later is needed.
3. The worker answers the client's `hello` itself and never passes it on, as it
   can carry a login. The answer offers no authentication method, no
   compression, no streaming and no replica set, so a client treats the worker
   as one server. A client that sends its own credential is refused.

Each connection of a driver is one proxied connection with its own login.

## What is passed on

The handshake may use `OP_QUERY`. Everything else must be `OP_MSG`. The
command is the first field of its body, and only these are passed to the server:

`aggregate`, `buildInfo`, `collMod`, `collStats`, `connectionStatus`, `count`,
`create`, `createIndexes`, `dbStats`, `delete`, `distinct`, `drop`,
`dropDatabase`, `dropIndexes`, `endSessions`, `explain`, `find`,
`findAndModify`, `getMore`, `insert`, `killCursors`, `listCollections`,
`listDatabases`, `listIndexes`, `ping`, `renameCollection`, `update`.

The server keeps its own data, users and roles among it, in the `admin`,
`config` and `local` databases and in `system.` collections, so:

* Nothing is passed on for `config` or `local`. For `admin` only `buildInfo`,
  `connectionStatus`, `endSessions`, `listDatabases`, `ping` and
  `renameCollection` are.
* A command that names a `system.` collection is refused, as is one that names a
  collection in any way but by its name, and a database or collection name with a
  NUL byte.
* Both names of a rename are checked, and so is the command inside `explain`.
* In a pipeline, only known stages are passed on. Every database and collection
  that `$lookup`, `$graphLookup`, `$unionWith`, `$out` or `$merge` names is
  checked, in nested pipelines and view definitions too.

Any other command, among them every command that logs in or out or changes a
user or a role, is answered with error 13 (`Unauthorized`) and not passed on.
So is a command with a field given twice, with a `$audit`, `$tenant`,
`$impersonat...`, `startTransaction` or `autocommit` field, or with a document sequence other than the documents of
an `insert`, `update` or `delete`. The connection goes on, as tools send such
commands on their own when they start.

The connection ends on a message that cannot be parsed, another opcode, an
unknown required flag, or an unacknowledged write (`w: 0`). The flag that lets a
server stream several replies is removed before a command is sent on.

## Audit

One record before a command is sent (`sent`), one with its result (`ok` or
`error` with the server's error code, also for write errors), and one (`refused`)
for a command that was not passed on. A record holds the session and connection
ids, the command name when it is in a fixed list and `other` otherwise, and the
length of the message. It holds no database or collection name, argument,
document or error text. The `hello` handshake and heartbeat is answered by the
worker and not recorded.

A command is not sent before its record is written, and a failed write ends the
session, as for the other database targets. The audit events disabled setting
applies in the same way.

## Delivery order

1. The relay, its handler and a test against a real server (#1376).
2. The `mongodb` target type, controller session input, API and CLI, in the same
   change that registers the handler (#1377).

## Security decisions

The owner's answers for database targets (#28) apply: plain text on the
client's loopback leg is acceptable, restricting databases is deferred, and a
failed audit write ends the session.

## Open questions

None of these block the relay; each is built the stricter way.

1. **Should user and role management be allowed?** An injected user with that
   privilege could set its own password and then sign in directly. Refused.
2. **Should records name the database and collection?** Names can hold personal
   data. Not recorded.
3. **Should other commands be allowed**, such as `serverStatus` or `validate`?
   Each one added needs a look at what it can do. Not allowed.
