# Data masking and guardrails

The controller configuration can set two kinds of rules. Masking works on `ssh`,
`http`, `postgres` and `mysql` sessions, guardrails on `ssh`, `postgres`,
`mysql`, `redis` and `mssql` sessions:

- **Masking** replaces sensitive text in what the target sends back.
- **Guardrails** refuse commands before they reach the target.

The designs are in [rfc/data-masking.md](rfc/data-masking.md) and
[rfc/guardrails.md](rfc/guardrails.md). They describe more than is built.

## Business case

People with legitimate access to production still run the wrong command, and
still see data they do not need. Platform and SRE teams use guardrails to stop
or slow down destructive commands before they reach a server. Security and
compliance teams use masking to keep personal data and keys off screens and
recordings, and a second person's approval as a change control over risky
statements. Auditors get a record of what was refused and who approved what.
Without these controls, access to a target means everything the target account
can do.

## What an organisation uses it for

- A small team stops `shutdown` and `reboot` on its only production host: a
  `deny` rule refuses the command, and the mistake costs nothing.
- A database administrator may run a `delete` only after a colleague reads the
  exact statement and approves it, once.
- A support engineer looks up a customer record and sees a mask where the
  national identity number is.
- During an incident, a team lead adds a stored rule that refuses `drop` on the
  affected project, without restarting the controller.
- An auditor reads the refused and approved events to show that risky changes
  had a second pair of eyes. This supports a change control; it does not by
  itself make an organisation compliant with any standard.

## Which sessions the rules work on

The rules are applied by the worker to `ssh` sessions that use an
[injected credential](ssh-credential-injection.md) and to
[`postgres` and `mysql` sessions](database-targets.md), guardrail rules also to
[`redis` sessions](#guardrails-on-redis), and masking rules also to
[`http` sessions](connect-http.md). A target that requires a rule set gets no
other kind of session:

- A `tcp`, `rdp` or `kubernetes` target is refused.
- An `http` target that requires guardrails is refused.
- An `ssh` target without an injected credential is relayed as plain TCP
  otherwise, so its connections are refused.
- A worker that does not support rule sets gets no connection to the target.
  Upgrade every worker that serves it.

`required_for = "all-targets"` therefore stops every session that is not an
`ssh` session with an injected credential, a `postgres` or `mysql` session,
for guardrails a `redis` session or, for masking, an `http` session.

## Masking on `http` targets

The worker masks response bodies, whatever their content type. It refuses what it
can not scan as it is sent:

- It asks the application for an uncompressed body and answers 502 if the body
  has another `Content-Encoding`.
- It removes `Range` and `If-Range` from requests and answers 502 to a partial
  response, so a value can not be fetched in pieces.
- It answers 502 to any charset but UTF-8, US-ASCII, ISO-8859 and
  Windows-125x, and to a `Content-Type` it can not parse. It breaks the
  connection on a UTF-16 or UTF-32 byte order mark.
- It refuses protocol upgrades, WebSockets included, and HTTP/1.0 requests.
- It removes trailers, `Content-Length`, `ETag` and digest headers, which
  describe the unmasked body.

If masking or its audit fails in the middle of a body, the connection is broken
and the bytes not yet scanned are dropped. The worker holds back the last few
KiB of a body until more arrives or the body ends, so a streamed response, such
as server-sent events, is delayed.

**Response headers are not masked**, cookies and redirect URLs included. Request
bodies are not masked. As on `ssh`, a user who can make the application return a
value reshaped (encoded, or split across responses) can get it past the rules.

## Masking on database targets

The worker masks each value of a result row on its own, and the text of errors,
notices and column names. Only text can be scanned, so a masked connection ends
when it asks for anything else.

On `postgres` targets these are refused:

- results in binary format, binary cursors included
- `COPY ... TO STDOUT`
- function calls of the protocol (SQL functions work)
- named portals, which an SQL command could replace with a binary cursor

`psql` works. A driver that asks for binary results does not: many do by
default, pgx and JDBC among them. Make yours use text results (for pgx,
`default_query_exec_mode=exec` or `simple_protocol`).

On `mysql` targets these are refused:

- prepared statements, whose results are binary. Set your driver to send plain
  queries (for go-sql-driver, `interpolateParams=true`).
- the field list command (`mysql` uses it for tab completion: start it with
  `--no-auto-rehash`)
- result character sets other than `utf8mb4`, `utf8mb3`, `latin1`, `ascii` and
  `binary`

A message of more than 16 MiB ends the connection.

A value the database itself writes in another form is not matched. That includes
`bytea` columns in PostgreSQL, which are sent as hexadecimal, and a value a query
encodes, splits or converts to another character set.

## Guardrails on database targets

The worker checks the text of each statement before it is sent to a `postgres`,
`mysql` or `mssql` server: a query or SQL batch, and the text of a prepared
statement when it is prepared. It is a safety net against mistakes, **not** a limit on what a user can
do. The same act can be written many ways (comments, quoting, a `DO` block, a
function or procedure that already exists). The database's own permissions are
that limit.

- A blocked statement is not sent. The client gets the rule's message, or a
  fixed one, and the connection is closed. After 5 blocked statements the
  session is over.
- Each block writes an audit record with outcome `refused` and the rule id, and
  a worker system event, neither with the statement. A session with guardrails is refused while audit events are
  disabled, whatever `allow_unaudited_database_sessions` says.
- The whole message is matched, and each of its lines. Use `regexp` rules with
  `(?i)` to ignore case: a `prefix` rule misses a statement behind a comment or
  another statement on the same line.
- A statement may be up to 64 KiB and may end its lines with CRLF. A longer one,
  or one with other control or format characters, is refused.
- Parameter values, the data of `COPY FROM STDIN` and what stored code does are
  not inspected. An execution of a statement the worker did not see prepared is
  refused, and on record like a blocked one. After a `DEALLOCATE` or `DISCARD
  ALL` sent by the client the names it discards must be prepared again.
- A `postgres` or `mysql` statement that matches a `require_review` rule is
  held for [review](#reviews-of-database-statements). The rule may name the
  target or be `all_targets = true`. A `require_review` rule that names an
  `mssql` target stops the controller from starting, and a stored one that names
  it is refused; an `all_targets` one refuses the SQL Server statements it
  matches. A `postgres` or `mysql` session that such a rule may apply to gets no
  connection from a worker that cannot hold statements: upgrade it.
- On SQL Server, where a rule applies the only procedure calls passed on are a
  single `sp_executesql`, `sp_prepare` or `sp_prepexec` per request. Executing a
  prepared handle (`sp_execute`), `sp_unprepare`, cursors, any other procedure
  called directly, several calls in one request and a parameter the worker
  cannot read are refused. Many client libraries use these, so try your
  clients. `EXEC` inside a SQL batch is matched as text only. Without a rule,
  nothing changes.
- A rule [stored through the API](#guardrail-rules-stored-through-the-api) may
  name these targets too. `postgres` and `mysql` take `deny` and
  `require_review`, `mssql` takes `deny` only.
- Upgrade every worker that serves these targets first. An older worker gets no
  connection.

**On upgrade:** a rule with `all_targets = true` that was written for `ssh`
commands now applies to `postgres`, `mysql` and `mssql` statements too. Before, those
targets got no session when guardrails were required.

For example, to stop `DROP TABLE` on a SQL Server target:

```sh
hadd guardrail-rules create -scope-id p_1234567890 -name no-drop \
  -match-kind regexp -pattern '(?i)drop\s+table' \
  -target-id tms_1234567890
```

A client that sends `DROP TABLE t` gets the error `the statement was blocked by
a guardrail rule`, or the rule's message, and the connection is closed. A
request that cannot be inspected gets `the command cannot be inspected and
guardrail rules apply to this target`.

### Reviews of database statements

To hold the `delete` statements of one PostgreSQL target with a stored rule:

```sh
hadd guardrail-rules create -scope-id p_1234567890 -name review-delete \
  -match-kind regexp -pattern '(?i)\bdelete\b' -action require_review \
  -target-id tpg_1234567890
```

A matching statement is not sent. The client is refused, the connection is
closed, and a pending review is recorded. After another user approves it (see
[Command reviews](#command-reviews) for the commands and grants), send exactly
the same statement again on a new connection: it runs once.

```hcl
guardrail_rules {
  required_for = "all-targets"

  rule "review-delete" {
    match   = "regexp"
    pattern = "(?i)\\bdelete\\b"
    action  = "require_review"
    applies_to { all_targets = true }
  }
}
```

```text
$ hadd connect postgres -target-id tpg_1234567890
db=> delete from orders where id = 7;
FATAL:  the statement needs a review: once another user approves it, run exactly the same statement again
$ hadd guardrail-reviews list -scope-id p_1234567890    # the approver
$ hadd guardrail-reviews approve -id <review id>
$ hadd connect postgres -target-id tpg_1234567890        # the requester
db=> delete from orders where id = 7;
DELETE 1
```

Only a plain query can be approved, as `psql` and `mysql` send it. These are
refused, because an approval of the text would not cover what runs, with the
message "the statement needs a review and cannot be approved in this form: send
it as one plain query without parameters or prepared statements, of at most 8
KiB":

- prepared statements, of the protocol or with SQL `PREPARE`
- on `postgres`, text with a parameter placeholder such as `$1`
- a statement longer than 8 KiB

Drivers that prepare every query (pgx and JDBC by default) need their simple
query setting. If the review can not be checked or recorded, the statement is
refused and the whole session ends. A statement that waits for a review does not
count towards the limit of blocked statements.

## Guardrails on Redis

The worker checks each command before it is sent to the server of a `redis`
target. A rule is matched against one line: the command name in lower case,
followed by each argument in double quotes, separated by a space. Bytes that are
not printable are escaped, as in a Go string.

| Command typed in `redis-cli` | Line the rules match |
| --- | --- |
| `PING` | `ping` |
| `SET user:1 "Ann Lee"` | `set "user:1" "Ann Lee"` |
| `DEL user:1 user:2` | `del "user:1" "user:2"` |
| `CLIENT SETNAME app` | `client "SETNAME" "app"` |

Rules are written in the controller configuration:

```hcl
guardrail_rules {
  required_for = ["trds_1234567890"]

  rule "no-user-deletes" {
    match   = "regexp"
    pattern = "^(del|unlink) .*\"user:"
    action  = "deny"
    message = "Deleting users is not allowed."
    applies_to { target_ids = ["trds_1234567890"] }
  }

  rule "no-key-scans" {
    match   = "prefix"
    pattern = "keys"
    action  = "deny"
    message = "Use SCAN instead of KEYS."
    applies_to { target_ids = ["trds_1234567890"] }
  }
}
```

With these rules `DEL user:1` gets `ERR Deleting users is not allowed.`, is not
sent, and the connection is closed:

```text
127.0.0.1:41233> DEL user:1
(error) ERR Deleting users is not allowed.
```

- The text of a command is matched, not what it does: `unlink`, `expire` or
  `rename` can also remove a key. It is a safety net against mistakes; the
  server's ACL is the limit on what a user can do.
- A `prefix` pattern must be followed by a space or the end of the line. Use
  `regexp` to match part of an argument.
- Each command is checked before it is sent. Commands of a pipeline that came
  before a blocked one have already run. A command blocked inside `MULTI` closes
  the connection, so nothing of the transaction runs.
- After 5 blocked commands the session is over.
- A command whose line is longer than 64 KiB is blocked, and so is data that is
  not a Redis command array.
- A `require_review` rule that names a `redis` target stops the controller from
  starting. One for `all_targets` refuses the commands it matches.
- Each block writes an audit record with outcome `refused` and the rule id, and
  a worker system event. Neither holds the command or an argument. A session
  with guardrails is refused while audit events are disabled.
- `hadd guardrail-rules` and the web UI do not take `redis` targets.
- A worker from an older release gets no connection to a target with rules.

**On upgrade:** a rule with `all_targets = true` now applies to Redis commands
too. Before, those targets got no session when guardrails were required.

## Configuration

Both blocks are top-level blocks of the controller configuration. Neither is
present by default.

```hcl
masking_rules {
  required_for = ["tssh_1234567890"]

  rule "ssn" {
    detector = "us_ssn"
    applies_to { target_ids = ["tssh_1234567890"] }
  }

  rule "internal-key" {
    detector    = "regex"
    regex       = "key-[0-9a-f]{32}"
    replacement = "[key]"
    applies_to { target_ids = ["tssh_1234567890"] }
  }
}

guardrail_rules {
  required_for = ["tssh_1234567890"]

  rule "no-recursive-delete" {
    match   = "regexp"
    pattern = "rm\\s+-[a-z]*r"
    action  = "deny"
    message = "Recursive delete is not allowed."
    applies_to { target_ids = ["tssh_1234567890"] }
  }
}
```

- `required_for` says which targets must have the rules: `"all-targets"` or a
  list of target ids. A target named here gets no session unless the worker can
  apply the rules. It has to be set.
- `applies_to` says which sessions one rule is part of: `all_targets = true` or
  `target_ids`. A rule cannot reach beyond `required_for`: its `target_ids` must
  be listed there, and `all_targets` needs `required_for = "all-targets"`. A
  target in `required_for` that a block has no rule for gets no session.
  Selecting by scope, role or principal is not supported.
- Masking detectors: `credit_card`, `iban`, `email`, `aws_access_key`, `jwt`,
  `private_key`, `github_token`, `slack_token`, `us_ssn` and `regex`. `regex`
  takes an RE2 pattern. At most 32 rules.
- Guardrail `match` is `prefix` or `regexp` (RE2). `action` is `deny` or
  `require_review` (see [Command reviews](#command-reviews)). At most 64 rules.

An unknown key, a rule that does not compile or reaches beyond
`required_for`, or a block without `required_for` stops the controller from
starting. Each rule label has to be unique within its block.

## Command reviews

[AI analyzer](ai-analyzer.md#approvals) rules with `require_approval` use the
same reviews. Only their approvals can use `-run-even-if-blocked`.

A command that matches a `require_review` rule, from the controller
configuration or stored through the API,
is refused: the channel closes and nothing reaches the target. A pending review
is recorded for that rule, target, user and exact command. Once another user
approves it, running the same command again succeeds, one time. A review and its
approval lapse after at most an hour. A command that also matches a `deny` rule
is denied, and cannot be approved.

The person who ran the command is not told that a review is waiting. Approvers
are told only through [notifier destinations that ask for it](notifier.md#guardrail-command-reviews);
otherwise they have to list the reviews. A runbook run is never released by an
approval.

A worker that cannot ask for approvals refuses sessions that have such a rule.
Upgrade workers before adding one.

```bash
hadd guardrail-reviews list -scope-id p_1234567890
hadd guardrail-reviews read -id <review id>
hadd guardrail-reviews approve -id <review id>
hadd guardrail-reviews deny -id <review id>
```

The web UI does the same under **Command Reviews** in a project. For a review of
an AI analyzer rule it has a **Run even though it's blocked** box, unchecked by
default.

Nobody has access to reviews by default, so matched commands stay refused until
a role grants it on the target's project. A grant has to name the type:
`type=*` does not cover it. Reading a command needs both `read` and `approve`.
Nobody can decide their own review, and a command with a masked part can only be
denied.

```
type=guardrail-review;actions=list
ids=*;type=guardrail-review;actions=read,approve,deny
```

## Guardrail rules stored through the API

Guardrail rules can also be stored through the API and managed with
`hadd guardrail-rules` or under **Guardrail rules** in a scope in the web UI,
without a restart or reload. They apply together with the
rules of the configuration, to sessions created after the change.

```bash
hadd guardrail-rules create -scope-id p_1234567890 -name no-reboot \
  -match-kind prefix -pattern reboot -target-id tssh_1234567890
hadd guardrail-rules list -scope-id p_1234567890
hadd guardrail-rules update -id grr_1234567890 -version 1 -enabled=false
hadd guardrail-rules delete -id grr_1234567890 -version 2
```

A stored guardrail rule is narrower than a configured one:

- `action` is `deny` or `require_review` (see [Command reviews](#command-reviews)),
  set with `-action`. A stored rule only adds restrictions: where a `deny` rule
  also matches, the command is denied.
- It names its targets (`-target-id`, up to 100). Each is an `ssh` target with
  an injected credential, or a `postgres`, `mysql` or `mssql` target, in the
  scope that owns the rule or below it. A rule that names an `mssql` target can
  only `deny` (`a rule that names an mssql target can only deny; require_review
  is not yet supported for it`). Selecting all targets, a scope, a role or a user
  is refused.
  See [guardrails on database targets](#guardrails-on-database-targets).
- A target with a stored rule gets no session unless the worker can apply it.

Nobody has access to these rules by default. A grant has to name the type:
`type=*` does not cover it.

```
type=guardrail-rule;actions=create,list
ids=*;type=guardrail-rule;actions=read,update,delete
```

**Separation of duties.** Disabling or deleting an enabled rule, or changing
what it matches or which targets it names, is refused for a user who could
connect to one of its targets (their roles allow `authorize-session`, or they
have a session on it). It is also refused while the user has an approved access
request, whatever it covers. Another administrator has to make the change. The
role that hadd gives to the creator of a project allows `authorize-session` on
every target in it, so that user cannot weaken rules there.

Each change writes an audit event with the rule id, the scope, the user and the
versions, never the pattern or the message.

## Masking rules stored through the API

Masking rules can also be stored through the API and managed with
`hadd masking-rules` or under **Masking rules** in a scope in the web UI,
without a restart or reload. They apply to sessions created after the change.

```bash
hadd masking-rules create -scope-id p_1234567890 -name ssn \
  -detector us_ssn -target-id tssh_1234567890
hadd masking-rules create -scope-id p_1234567890 -name internal-key \
  -detector regex -regex 'key-[0-9a-f]{32}' -replacement '[key]' \
  -target-id tssh_1234567890
hadd masking-rules list -scope-id p_1234567890
hadd masking-rules update -id mkr_1234567890 -version 1 -enabled=false
hadd masking-rules delete -id mkr_1234567890 -version 2
```

- Stored rules only add redactions. They cannot turn off or narrow a rule of
  the configuration.
- A rule names its targets (`-target-id`, up to 100). Each is an `http`,
  `postgres` or `mysql` target, or an `ssh` target with an injected credential,
  in the scope that owns the rule or below it. Selecting all targets, a scope, a
  role or a user is refused.
- A target with a stored rule gets no session unless the worker can apply it.
  The same happens when the controller cannot read the stored rules, or when the
  stored and configured rules of a target come to more than 32. The API counts
  only the stored ones.

Nobody has access to these rules by default. A grant has to name the type:
`type=*` does not cover it.

```
type=masking-rule;actions=create,list
ids=*;type=masking-rule;actions=read,update,delete
```

**Separation of duties** is the same as for guardrail rules: disabling or
deleting an enabled rule, or changing its detector, pattern or targets, is
refused for a user who could connect to one of its targets, or who has an
approved access request. Another administrator has to make the change.

Each change writes an audit event with the rule id, the scope, the user and the
versions, never the pattern or the replacement. A change that cannot be audited
is refused.

## What guardrails do not do

Guardrails check the command of an `exec` request (`ssh host command`). A shell
or subsystem (such as SFTP) cannot be checked, so sessions with guardrails
refuse both. They read the command text only: they do not stop a script that the
command runs from doing what a rule forbids.

**Input that is piped or typed into an allowed command is not inspected.**
`ssh -t host bash` is an interactive shell, and
`echo "drop table x" | ssh host psql` runs a statement no rule sees.

## Reload and audit

`SIGHUP` reloads the rules. If the new rules are refused, the controller keeps
the previous ones and reports the error. Removing both blocks is refused too:
restart the controller to turn the last rules off. A change reaches sessions
that a worker loads after the reload.

Each load writes an audit event with the rule ids, a hash of each rule set, the
number of targets in `required_for`, and how many of those ids name no target.
Check that last number after editing: a mistyped id protects nothing. The event
never holds a pattern, a replacement or a message.

Each controller reads its own configuration, so give all of them the same
rules.
