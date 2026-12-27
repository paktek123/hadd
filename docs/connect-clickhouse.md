# Connect to ClickHouse

`hadd connect clickhouse` authorizes a session against a target, opens the local
proxy and starts `clickhouse-client` pointed at it.

## Business case

Without a helper, a ClickHouse user runs `hadd connect`, reads the local port from the
output, copies the brokered username and password, and types them into the
client. Passwords then pass through screens and clipboards, and each team writes
its own wrapper script. Database users and on-call engineers get one command.
Security teams get a brokered password that the user does not have to see or
copy.

## What an organisation uses it for

1. **On call.** A responder runs one command during an incident and gets a
   clickhouse-client prompt on the affected database.
2. **Brokered logins.** A platform team attaches a credential source to the
   target so analysts connect without being handed the password.
3. **Short lived access.** A contractor gets a grant on one target for the length
   of a task and connects with the same command as everyone else.
4. **Scripts.** A small team runs a maintenance query from a job by passing
   client options after `--`.
5. **Audit.** An auditor asks who reached the database; each run is a hadd
   session tied to a user and a target.

## Examples

The target is a `tcp` target whose default client port is the ClickHouse port
(usually 9000).

Connect, naming the database. hadd runs `clickhouse-client --host 127.0.0.1 --port <local port> --database app --user <username>`:

```shell-session
$ hadd connect clickhouse -target-id ttcp_1234567890 -dbname app
```

With a target alias, or with a target name and scope:

```shell-session
$ hadd connect clickhouse prod-db -dbname app
$ hadd connect clickhouse -target-name prod-db -target-scope-name databases
```

With a username when no credential is brokered:

```shell-session
$ hadd connect clickhouse -target-id ttcp_1234567890 -username report
```

With the client at another path, and extra client options after `--`:

```shell-session
$ hadd connect clickhouse -target-id ttcp_1234567890 -exec /opt/bin/clickhouse-client -- --help
```

With an authorization token from `hadd targets authorize-session`:

```shell-session
$ hadd connect clickhouse -authz-token <token>
```

The use cases above are these commands: on call and audit use the first, a
brokered login needs no `-username`, and a script adds its client options after
`--`. You see the output of `clickhouse-client`; when it exits, hadd ends the session.

An unknown style is refused:

```shell-session
$ hadd connect clickhouse -target-id ttcp_1234567890 -style other -exec clickhouse-client
Failed to collect args: unsupported ClickHouse style: other
```

## Configuration reference

| Flag | Environment variable | Default | Meaning | Example |
| --- | --- | --- | --- | --- |
| `-style` | `HADD_CONNECT_CLICKHOUSE_STYLE` | `clickhouse-client` | client to start; only `clickhouse-client` | `clickhouse-client` |
| `-dbname` | `HADD_CONNECT_DBNAME` | none | database | `app` |
| `-username` | `HADD_CONNECT_USERNAME` | none | used when no username is brokered | `report` |
| `-exec` | | the style | program to run | `/opt/bin/clickhouse-client` |

The other flags are the ones of `hadd connect`.

## Security and audit

* The user needs `authorize-session` on the target, for example
  `ids=ttcp_1234567890;actions=authorize-session`.
* A brokered username is passed as an argument. A brokered password is passed in
  `CLICKHOUSE_PASSWORD`, never on the command line. Processes of the same operating
  system user, and administrators, can read the environment of the client.
* The session and its connections are recorded in hadd's audit events like any
  other `hadd connect` session. The password is not.

## Limits

* Only `username_password` brokered credentials are used; others are printed, as
  by `hadd connect`.
* The target must point at the native protocol port. `clickhouse-client` does not use TLS unless you ask: pass `-- --secure` for a TLS port. It checks the certificate against the local proxy address, so your client configuration has to allow for that. hadd does not turn certificate checking off for you. When no password is brokered and the user has one, pass `-- --ask-password`.
