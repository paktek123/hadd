# PostgreSQL and MySQL targets

On a `postgres` or `mysql` target the worker logs in to the database itself,
with a user name and password the user never sees, and writes an audit event
for each statement. The design is in
[rfc/database-targets.md](rfc/database-targets.md).

## Before you start

- The database server must accept TLS, and you need the CA certificate that
  signed its certificate and the name in that certificate. There is no option
  to skip verification.
- PostgreSQL must authenticate the user with `scram-sha-256`. MD5, clear text
  and trust authentication are refused.
  MySQL may use `caching_sha2_password` or `mysql_native_password`.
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

Use `hadd targets create mysql` for MySQL. The port defaults to 5432 or 3306.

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
```

`PORT` is the one `hadd connect` prints. The user name your client sends is
replaced, and no password is asked for by the worker. Name the database:
`psql` otherwise uses your own user name.

## What is audited

One event per statement or protocol command, with the session, the connection,
the command, the first keyword, the length and the outcome. Statement text,
parameters, rows and database error messages are not recorded.

A statement is not sent to the database before its audit record has been
written. If a write fails, the worker ends the session.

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
- Guardrail rules and masking apply, see [Guardrails](#guardrails) and
  [Masking](#masking).
- PostgreSQL `replication` connections and MySQL `LOAD DATA LOCAL` and
  `COM_CHANGE_USER` are refused.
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

A `deny` rule of the controller configuration can stop statements. It names the
target as it names an `ssh` target:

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
