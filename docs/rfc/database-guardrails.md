# RFC: Guardrails for database sessions

Status: approved for building. Delivery steps 1 and 2 (`deny` on `postgres` and
`mysql`, from the configuration and from stored rules) are built, as is step 4
for `mssql`. The owner accepted every recommendation; see
[owner decisions](#owner-decisions).
Tracking: issue #1401, a follow-up to epic #88.

## Summary

Guardrail rules inspect `ssh` commands only. This extends them to statements
sent through database targets: a rule can deny a statement or hold it until a
second user approves it. It adds no new kind of rule. It follows
[guardrails.md](guardrails.md) and the database relay designs
([database-targets.md](database-targets.md), [mssql-targets.md](mssql-targets.md),
[redis-targets.md](redis-targets.md), [mongodb-targets.md](mongodb-targets.md)).

## What this can and cannot stop

A rule matches text. In SQL the same act can be written many ways (comments,
quoting, `EXEC('...')`, a function or procedure that already exists, a `DO`
block), so guardrails are a safety net against mistakes, **not** a limit on what
a user can do. The database's own permissions are that limit. The documentation
has to say so wherever rules are described.

## Where the check happens

In the worker's relay, before the statement is sent. It is checked before the
`sent` audit record, so that a blocked statement is never recorded as sent.

| Protocol | Inspected | Refused when guardrails apply, because it cannot be inspected |
| --- | --- | --- |
| `postgres` | the text of `Query` and `Parse` | nothing more: the relay already refuses function calls and messages it does not know |
| `mysql` | the text of `query` and `prepare` | any command whose statement text the relay does not have |
| `mssql` | the text of a SQL batch, `sp_executesql`, `sp_prepare`, `sp_prepexec`, only where a rule is written (decision 1) | other RPCs, `sp_cursor*` among them; a parameter the relay cannot read |
| `redis` | the command name and its arguments (decision 2) | a command the relay cannot parse |
| `mongodb` | nothing (decision 2) | a target that requires guardrails |

A prepared statement is checked when it is prepared, and each later execution of
it is allowed only if the worker saw that prepare on the same connection and it
passed. An execution of a statement the worker did not see prepared is refused.
A name
that a `DEALLOCATE` or `DISCARD ALL` sent by the client discards is forgotten,
and then refused until it is prepared again; where the worker cannot tell which
name is meant, it forgets all of them. `PREPARE`, `DO` and `CALL` keep the
others: what stored code discards and prepares at run time is not inspected.

Not inspected, and documented as such: parameter values, the data of
`COPY FROM STDIN`, and what a stored function, procedure or trigger does.

A text that fails the checks of `ssh` guardrails (invalid UTF-8, control or
format characters, too long) is refused (decision 4). Both the raw and the
normalised text are matched. The whole message is matched once, however many
statements it holds. A `regexp` rule needs `(?i)` to ignore case. A `prefix`
rule matches only the start of the message, so a leading comment or an earlier
statement gets past it; use `regexp`.

## Deny and require review

A blocked statement is not sent. The client gets a fixed error with the rule's
message, never the statement (decision 5). An audit record says it was refused,
with ids and the rule id only. The limit on blocked commands of
[guardrails.md](guardrails.md) (decision 6 there) ends the session.

Review works as for `ssh`: the statement is refused, a pending review is
recorded, and running the same statement again after another user approves it
succeeds once. The review stores the masked statement for the approver, a
statement with a masked part can only be denied, and notifications carry ids
only. The approval binds the rule, target, requester and the SHA-256 of the
statement text, **not its parameters** (decision 3).

## Configuration and stored rules

No new block and no new field.

- `guardrail_rules` in the controller configuration and rules stored through the
  API name database targets the same way they name `ssh` targets. `deny` wins,
  and a stored rule can only add restrictions.
- A protocol is accepted as a rule's target only once its worker handler
  enforces rules. Until then the controller refuses it, as today.
- An `all_targets` rule written for `ssh` commands starts to apply to database
  statements (decision 6).
- A session is given to a worker only when the worker states that it can apply
  guardrails to that protocol. An older worker gets no connection. A worker
  that is delivered a rule set it cannot apply refuses the session.
- Audit events disabled: see decision 7.

## CLI and web UI

`hadd guardrail-rules` and `hadd guardrail-reviews` need no new command. The
API, CLI and web UI accept database target ids for stored rules once the worker
enforces them, and the web UI's target picker lists them then. The review page
and `guardrail-reviews read` show the statement as they show a command; the
review should also say which kind of target it is for.

## Delivery order

Each step is usable and nothing is accepted before it is enforced.

1. An inspection hook in the `postgres` and `mysql` relays with `deny`, the
   worker capability, and the controller accepting those targets from the
   configuration.
2. Stored rules, CLI and web UI for those targets.
3. `require_review`.
4. `mssql` and `redis`, each with or after its target type. `mongodb` is not
   part of this work.

Each step is tested with the real client programs that CI already runs, and with
tests that no statement text reaches a log, error or audit event.

## Owner decisions

The owner accepted these on issue #1401's design (#1404).

1. **SQL Server.** Guardrails apply to an `mssql` target only where an
   administrator writes a rule for it. With no rule, no SQL text is filtered:
   the relay still relies on the server's permissions.
2. **Redis and MongoDB.** Redis rules match the command line: the command name
   in lower case followed by its arguments, each quoted, separated by a space,
   with a binary argument shown escaped. MongoDB is left out: a `mongodb` target
   that requires guardrails is refused.
3. **Parameters in review.** A statement with parameters that matches a
   `require_review` rule is refused and cannot be approved.
4. **Long and multi-line statements.** For database statements CRLF is allowed
   and up to 64 KiB is inspected for `deny`; a statement that needs review is
   limited to 8 KiB; anything longer is refused. This raises a limit of the
   security decision on #88, for database targets only.
5. **The connection after a block** is closed, after the fixed error.
6. **Existing `all_targets` rules** apply to database sessions too. The upgrade
   notes have to say so.
7. **Audit events disabled.** A session with guardrails is refused, whatever
   the setting for unaudited database sessions.
8. **MongoDB user and role commands** stay refused.
9. **Database and collection names** stay out of MongoDB audit records.
10. **No other MongoDB commands** are added.
11. **Redis** `FLUSHDB` and `FLUSHALL` are refused as administrative commands,
    and `RESTORE` stays allowed. This is a change to the relay, separate from
    guardrails.
