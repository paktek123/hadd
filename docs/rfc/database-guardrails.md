# RFC: Guardrails for database sessions

Status: proposed. Nothing here is built. The [open decisions](#open-decisions)
are for the owner.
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
| `mssql` | the text of a SQL batch, `sp_executesql`, `sp_prepare`, `sp_prepexec` (decision 1) | other RPCs, `sp_cursor*` among them; a parameter the relay cannot read |
| `redis` | decision 2 | |
| `mongodb` | decision 2 | |

A prepared statement is checked when it is prepared, and each later execution of
it is allowed only if the worker saw that prepare on the same connection and it
passed. An execution of a statement the worker did not see prepared is refused.
Names that SQL can redefine (`PREPARE`, `DEALLOCATE` and similar) are forgotten,
as the audit record already does, and then refused.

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
4. `mssql`, `redis` and `mongodb`, as decided, each with or after its target
   type.

Each step is tested with the real client programs that CI already runs, and with
tests that no statement text reaches a log, error or audit event.

## Open decisions

1. **SQL Server.** You decided that the SQL Server relay relies on the server's
   permissions and filters no SQL text. Do guardrails apply to `mssql` targets?
   *Recommendation:* yes, when an administrator writes a rule for one. That
   decision was about the relay refusing changes of the logged-in user on its
   own; a rule is opt-in and documented as a safety net. It does not change that
   decision: with no rule, nothing is filtered. If no, `mssql` targets stay
   refused wherever guardrails are required.
2. **Redis and MongoDB, which have no statement text.** *Recommendation:* Redis:
   match the command line, the command name in lower case followed by its
   arguments, each quoted, separated by a space; a command with a binary
   argument is matched with that argument shown escaped. MongoDB: not in this
   work. A BSON command has no single agreed text form, and its relay already
   passes only listed commands. A `mongodb` target that requires guardrails
   stays refused.
3. **Parameters in review.** An approval of `delete from t where id = $1` would
   cover any value. *Recommendation:* a statement with parameters that matches a
   `require_review` rule is refused and cannot be approved. Binding parameters
   can be designed later.
4. **Long and multi-line statements.** `ssh` commands are limited to 8 KiB and a
   carriage return is refused; SQL is often longer and Windows clients send
   CRLF. *Recommendation:* for database statements allow CRLF, and inspect up to
   64 KiB for `deny`; keep 8 KiB for a statement that needs review; refuse
   anything longer. This raises a limit of the security decision on #88, for
   database targets only.
5. **The connection after a block.** *Recommendation:* close it, after the fixed
   error. Keeping it open means reproducing each protocol's transaction state,
   and a mistake there could run part of a transaction. Applications then have
   to reconnect.
6. **Existing `all_targets` rules.** *Recommendation:* apply them to database
   sessions too, and say so in the upgrade notes. A target that requires
   guardrails is refused today, so no working session gets stricter rules than
   no session at all. A rule with `target_ids` is unaffected.
7. **Audit events disabled.** An operator can let database sessions run without
   statement audit. *Recommendation:* a session with guardrails is refused
   while audit events are disabled, whatever that setting, because blocks and
   reviews must be recorded.

### Questions already open on the relays

These came with the relay designs and are still unanswered. None blocks this
design. The relays are built as described here today.

8. **MongoDB user and role commands.** Refused today. *Recommendation:* keep
   refusing them; an injected user with that privilege could set its own
   password and then sign in directly.
9. **Database and collection names in MongoDB audit records.** Not recorded
   today. *Recommendation:* keep them out; names can hold personal data.
10. **Other MongoDB commands**, such as `serverStatus` or `validate`. Not
    allowed today. *Recommendation:* add none until someone needs one, then
    review each.
11. **Redis `FLUSHDB`, `FLUSHALL` and `RESTORE`.** Allowed today.
    *Recommendation:* refuse `FLUSHDB` and `FLUSHALL` as administrative, in line
    with the answer on #28 to always refuse administrative commands, and keep
    `RESTORE`, which writes one key, as a data command.
