# Connect to SQL Server

`hadd connect mssql` authorizes a session against a target, opens the local
proxy and starts `sqlcmd` pointed at it.

## Business case

Without a helper, a SQL Server user runs `hadd connect`, reads the local port from the
output, copies the brokered username and password, and types them into the
client. Passwords then pass through screens and clipboards, and each team writes
its own wrapper script. Database users and on-call engineers get one command.
Security teams get a brokered password that the user does not have to see or
copy.

## What an organisation uses it for

1. **On call.** A responder runs one command during an incident and gets a
   sqlcmd prompt on the affected database.
2. **Brokered logins.** A platform team attaches a credential source to the
   target so analysts connect without being handed the password.
3. **Short lived access.** A contractor gets a grant on one target for the length
   of a task and connects with the same command as everyone else.
4. **Scripts.** A small team runs a maintenance query from a job by passing
   client options after `--`.
5. **Audit.** An auditor asks who reached the database; each run is a hadd
   session tied to a user and a target.

## Examples

The target is a `tcp` target whose default client port is the SQL Server port
(usually 1433).

Connect, naming the database. hadd runs `sqlcmd -S tcp:127.0.0.1,<local port> -d app -U <username>`:

```shell-session
$ hadd connect mssql -target-id ttcp_1234567890 -dbname app
```

With a target alias, or with a target name and scope:

```shell-session
$ hadd connect mssql prod-db -dbname app
$ hadd connect mssql -target-name prod-db -target-scope-name databases
```

With a username when no credential is brokered:

```shell-session
$ hadd connect mssql -target-id ttcp_1234567890 -username report
```

With the client at another path, and extra client options after `--`:

```shell-session
$ hadd connect mssql -target-id ttcp_1234567890 -exec /opt/bin/sqlcmd -- --help
```

With an authorization token from `hadd targets authorize-session`:

```shell-session
$ hadd connect mssql -authz-token <token>
```

The use cases above are these commands: on call and audit use the first, a
brokered login needs no `-username`, and a script adds its client options after
`--`. You see the output of `sqlcmd`; when it exits, hadd ends the session.

An unknown style is refused:

```shell-session
$ hadd connect mssql -target-id ttcp_1234567890 -style other -exec sqlcmd
Failed to collect args: unsupported SQL Server style: other
```

## Configuration reference

| Flag | Environment variable | Default | Meaning | Example |
| --- | --- | --- | --- | --- |
| `-style` | `HADD_CONNECT_MSSQL_STYLE` | `sqlcmd` | client to start; only `sqlcmd` | `sqlcmd` |
| `-dbname` | `HADD_CONNECT_DBNAME` | none | database | `app` |
| `-username` | `HADD_CONNECT_USERNAME` | none | used when no username is brokered | `report` |
| `-exec` | | the style | program to run | `/opt/bin/sqlcmd` |

The other flags are the ones of `hadd connect`.

## Security and audit

* The user needs `authorize-session` on the target, for example
  `ids=ttcp_1234567890;actions=authorize-session`.
* A brokered username is passed as an argument. A brokered password is passed in
  `SQLCMDPASSWORD`, never on the command line. Processes of the same operating
  system user, and administrators, can read the environment of the client.
* The session and its connections are recorded in hadd's audit events like any
  other `hadd connect` session. The password is not.

## Limits

* Only `username_password` brokered credentials are used; others are printed, as
  by `hadd connect`.
* `sqlcmd` checks the server certificate against the name it connects to, which is the local proxy address. Pass the options your server needs after `--`, for example `-- -N -F sql.example.com` with a client that supports `-F`. hadd does not turn certificate checking off for you.
