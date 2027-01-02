# PostgreSQL, MySQL, SQL Server, MongoDB and Redis targets

Redis works differently in places: see [Redis](#redis) at the end.

On a `postgres`, `mysql`, `mssql` or `mongodb` target the worker logs in to the database itself,
with a user name and password the user never sees, and writes an audit event
for each statement. The design is in
[rfc/database-targets.md](rfc/database-targets.md), for SQL Server in
[rfc/mssql-targets.md](rfc/mssql-targets.md) and for MongoDB in
[rfc/mongodb-targets.md](rfc/mongodb-targets.md).

## Business case

A database password that every engineer holds is copied into shell history,
chat and wikis, and cannot be taken away from one person. With a database
target the worker holds the login, access is a hadd grant that can be removed,
and each statement leaves an audit event. This helps database and platform
teams who hand out access, security teams who have to answer who ran what, and
developers who need a connection without asking for a password.

## What an organisation uses it for

1. **Developer access.** A developer needs to read an application database.
   They get a grant on one target and connect without ever seeing a password.
2. **On call.** A responder runs `hadd connect` during an incident; afterwards
   the audit events show which statements were sent in that session.
3. **Offboarding.** Someone leaves. Removing their account ends their access,
   and no shared database password has to be rotated because they never had it.
4. **Vault-issued logins.** A platform team attaches a Vault generic library so
   the worker signs in with a short-lived database user.
5. **Audit preparation.** An auditor asks who could reach a database. The
   targets and grants answer that, and the audit events show use.

## Before you start

- The database server must accept TLS, and you need the CA certificate that
  signed its certificate and the name in that certificate. There is no option
  to skip verification.
- PostgreSQL must authenticate the user with `scram-sha-256`. MD5, clear text
  and trust authentication are refused.
  MySQL may use `caching_sha2_password` or `mysql_native_password`.
  SQL Server must authenticate the user with SQL Server authentication (a user
  name and password). Windows and Entra ID authentication are not supported.
  MongoDB must be 4.4 or later, with the user defined in the `admin` database
  and `SCRAM-SHA-256`.
- The worker must be registered with worker credentials (worker-led or
  controller-led). A worker registered with a KMS cannot read the injected
  credential and refuses the session.
- Audit events must be enabled on the worker (`audit_enabled = true` in its
  `events` stanza, see [event-sinks.md](event-sinks.md)). Otherwise sessions are
  refused.

## Create a target

```bash
hadd targets create postgres -scope-id p_1234567890 -name orders \
  -address db.internal.example.com \
  -upstream-ca-certificate file://ca.pem \
  -upstream-tls-server-name db.internal.example.com

hadd credentials create username-password -credential-store-id csst_1234567890 \
  -username app -password env://DB_PASSWORD

hadd targets add-credential-sources -id tpg_1234567890 \
  -injected-application-credential-source credup_1234567890
```

Use `hadd targets create mysql` for MySQL, `hadd targets create mssql` for
SQL Server and `hadd targets create mongodb` for MongoDB. The port defaults to
5432, 3306, 1433 or 27017:

```bash
hadd targets create mongodb -scope-id p_1234567890 -name catalog \
  -address mongo.internal.example.com \
  -upstream-ca-certificate file://ca.pem \
  -upstream-tls-server-name mongo.internal.example.com

hadd targets add-credential-sources -id tmg_1234567890 \
  -injected-application-credential-source credup_1234567890
```

The only credential a database target accepts is one injected user name and
password, either stored in hadd or from a Vault generic credential library of
type `username_password`. Nothing can be brokered to the user.

## Connect

The leg from your client to the worker is inside the encrypted session, and the
worker declines TLS on it. Tell your client not to require TLS.

```bash
hadd connect -target-id tpg_1234567890
psql "host=127.0.0.1 port=PORT sslmode=disable dbname=orders"

hadd connect -target-id tmy_1234567890
mysql -h 127.0.0.1 -P PORT --ssl-mode=DISABLED -D orders

hadd connect -target-id tms_1234567890
sqlcmd -S tcp:127.0.0.1,PORT -No -U any -P any -d orders
```

For MongoDB, `hadd connect mongo` starts `mongosh` through the session:

```bash
hadd connect mongo -target-id tmg_1234567890 -dbname catalog
```

With another client, connect to one server without TLS and without a user name
or password:
`mongodb://127.0.0.1:PORT/catalog?directConnection=true`.

`PORT` is the one `hadd connect` prints. The user name your client sends is
replaced, and no password is asked for by the worker. Name the database:
`psql` otherwise uses your own user name. The ODBC `sqlcmd` asks for a user
name and a password of its own; give it any, they are discarded. `-No` is for
the ODBC `sqlcmd`; the Go one takes `-N disable`.

## Who the session is on SQL Server

SQL text is not filtered. `EXECUTE AS`, `SETUSER` and `sp_setapprole` reach the
server, so what a user can change to is decided by the server permissions of
the injected login. Give it only what the session needs: not `sysadmin`, no
`IMPERSONATE`, and no application role password within reach.

## Manage targets in the web UI

The web UI creates, shows and edits `postgres`, `mysql`, `mongodb` and `mssql`
targets.

1. In a project, open **Targets**, choose **New** and pick **SQL Server** (or
   PostgreSQL, MySQL or MongoDB).
2. Enter the name, address, port (1433 for SQL Server), the CA certificate and
   the TLS server name, then save.
3. On the target, open **Injected Application Credentials** and add one user
   name and password credential. Only that kind is offered.
4. The target list filters by the type. The card of a `mssql` target shows
   `hadd connect -target-id=<id> -addr=<controller>`; run it, then start
   `sqlcmd` as in [Connect](#connect). The card does not use
   `hadd connect mssql`, which does not pass `-No` or a placeholder login to
   `sqlcmd`.

The form has no guardrail setting.

## What is audited

One event per statement or protocol command, with the session, the connection,
the command, the first keyword, the length and the outcome. Statement text,
parameters, rows and database error messages are not recorded. For MongoDB the
record holds the command name, not the database, collection or documents.

A statement is not sent to the database before its audit record has been
written. If a write fails, the worker ends the session.

## Configuration reference

| Setting | Where | Default | Notes |
|---|---|---|---|
| default port (`-default-port`) | target | 5432, 3306, 27017, 6379 or 1433 | 1 to 65535 |
| default client port (`-default-client-port`) | target | none | local listener port |
| `-upstream-ca-certificate` | target | none | PEM CA certificates, no private key |
| `-upstream-tls-server-name` | target | none | a DNS name |
| `allow_unaudited_database_sessions` | worker stanza | `false` | see below |

## Running without audit events

An operator can let database sessions run while audit events are disabled, in
the worker configuration:

```hcl
worker {
  allow_unaudited_database_sessions = true
}
```

Statements in those sessions are not recorded. The setting does not apply to a
failed write when audit events are enabled: that still ends the session.

## Limits

- Sessions are not recorded.
- Guardrail `deny` rules apply to PostgreSQL, MySQL, Redis and SQL Server,
  `require_review` rules can hold PostgreSQL and MySQL statements, and
  masking to PostgreSQL and MySQL, see [Guardrails](#guardrails) and
  [Masking](#masking).
- PostgreSQL `replication` connections and MySQL `LOAD DATA LOCAL` and
  `COM_CHANGE_USER` are refused.
- MongoDB sessions pass on a fixed list of commands. User and role management,
  transactions, the `config` and `local` databases and `system.` collections are
  refused, and `admin` takes only a few commands. See
  [what is passed on](rfc/mongodb-targets.md#what-is-passed-on).
- Masking does not apply to SQL Server. A session of a `mssql` target that is
  given a masking rule set is refused. Where a guardrail rule applies, only
  some procedure calls are passed on, see
  [guardrails on database targets](masking-and-guardrails.md#guardrails-on-database-targets).
- For SQL Server, MARS, TDS 8.0 strict encryption, bulk load, distributed
  transactions and redirects to another server (Azure SQL) are refused or not
  offered. One audit record covers one batch or RPC message, and no error
  number is recorded.
- A `mssql` target has not been tried against a real SQL Server.
- Command guardrails and masking do not apply to MongoDB. A session of a
  `mongodb` target with either kind of rule set is refused.
- CI runs `mongosh` against MongoDB 8.0 through the worker's MongoDB relay
  alone, not through a whole session.
- CI runs the `psql` and `mysql` clients through a session against PostgreSQL
  17 and MySQL 8.4 containers (`internal/tests/database/`). Other versions,
  other clients, masking, `mysql_native_password`, Vault-issued credentials
  and managed database services have not been tried against real servers.

## Masking

The controller configuration can require that the worker masks sensitive text in
the results of a `postgres` or `mysql` target. A masked connection takes text
results only. See
[masking on database targets](masking-and-guardrails.md#masking-on-database-targets).

## Guardrails

A `deny` rule can stop statements, and on `postgres` and `mysql` a
`require_review` rule holds them until a second user approves (see
[reviews of database statements](masking-and-guardrails.md#reviews-of-database-statements)). A rule is written in the controller
configuration, or stored with `hadd guardrail-rules`, and names the target as it
names an `ssh` target:

```hcl
guardrail_rules {
  required_for = ["tpg_1234567890"]

  rule "no-drop" {
    match   = "regexp"
    pattern = "(?i)drop\\s+table"
    action  = "deny"
    message = "Dropping tables is not allowed."
    applies_to { target_ids = ["tpg_1234567890"] }
  }
}
```

See [guardrails on database targets](masking-and-guardrails.md#guardrails-on-database-targets).

## Redis

On a `redis` target the worker signs in to the server with `AUTH` over verified
TLS, using a user name and password the user never sees, and writes an audit
event for each command. The design and the rules are in
[rfc/redis-targets.md](rfc/redis-targets.md). The requirements for the worker
and audit events above apply. The server must listen with TLS, and a server
protected by `requirepass` needs the user name `default`.

```bash
hadd targets create redis -scope-id p_1234567890 -name cache \
  -address cache.internal.example.com \
  -upstream-ca-certificate file://ca.pem \
  -upstream-tls-server-name cache.internal.example.com

hadd targets add-credential-sources -id trds_1234567890 \
  -injected-application-credential-source credup_1234567890

hadd connect redis -target-id trds_1234567890
```

The port defaults to 6379. `hadd connect redis` starts `redis-cli` with no user
and no password. Another client must be set up the same way: without TLS to the
local listener, and without `AUTH`.

- Only listed commands reach the server: the data commands, transactions,
  `PUBLISH` and a few read-only connection commands. Scripts and functions,
  administrative commands (`FLUSHALL` and `FLUSHDB` among them; `ACL WHOAMI`
  and `ACL CAT` are allowed), `AUTH`, `RESET`, subscribing, monitoring and
  module commands are refused, and there is no setting that allows them.
- A command refused inside `MULTI` ends the connection.
- The audit event names the command, never a key, an argument, a result or the
  text of a server error.
- Guardrail `deny` rules written in the controller configuration apply to the
  commands, see
  [guardrails on Redis](masking-and-guardrails.md#guardrails-on-redis).
  Masking does not: a session that is given masking rules is refused.
- Give the user of the credential only the commands and keys it needs with the
  server's own ACL.

### Manage Redis targets in the web UI

1. In a project, open **Targets**, choose **New** and pick **Redis**.
2. Enter the name, address, port (6379), the CA certificate and the TLS server
   name, then save.
3. On the target, open **Injected Application Credentials** and add one user
   name and password credential. Only that kind is offered.
4. The target list has a **Redis** type filter. The card of the target shows
   `hadd connect redis -target-id=<id> -addr=<controller>`.

The form has no guardrail or masking setting.
