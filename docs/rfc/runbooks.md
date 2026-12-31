# RFC: Runbooks (parameterised, reviewable scripts run through targets)

Status: Approved for building (owner decision, 2026-12-27)  
Tracking: epic #89, issue #192  
Implemented by: definitions (API, CLI, web UI) and verification against
allow-listed repositories (`docs/runbooks.md`), and running over an `ssh`
session with approval, through the HTTP API and the CLI. The finished event
holds the outcome, not the exit status.

## Summary

A runbook is a reviewed, versioned script with declared parameters. Administrators
publish runbooks from a Git repository; users run them against a target without
free-form shell access. A run always goes through an existing target session,
so session recording, data masking and guardrails apply unchanged. This RFC is
an independent design; it describes user-visible behaviour only and does not
copy any other product's format or text.

## Goals

* Give users a safe alternative to free-form shell: they supply validated
  parameter values, never script text.
* Make what ran reproducible and auditable (pinned commit, script hash).
* Allow a run to require approval, reusing the access request machinery
  (`docs/rfc/access-requests.md`).
* Fail closed on any validation, fetch, hash or policy error.

## Non-goals

* A web UI in v1.
* AI authoring of runbooks.
* Interpreters that cannot take bound input (see Open security questions).
* Being a sandbox against a malicious script body (see Threat table).

## Runbook definition

A runbook is a versioned file in the Git source with:

* `name`, `description`.
* `target selector`: which targets it may be run against (target ids and/or
  scope; empty means none, never all; an explicit `all-targets` flag is
  required, as for masking and guardrails).
* `interpreter`: one that supports binding of parameters (first release:
  POSIX shell via environment variables/argv; SQL clients with bound
  parameters are a later slice).
* `parameters`, an ordered list. Each has:
  * `name` (validated, see below), `type` (`string`, `int`, `enum`, `bool`),
  * a mandatory RE2 `regex` (string) or `allowed_values` (enum), numeric
    bounds for `int`,
  * `max_length` (hard global cap, default 4 KiB, compile-time maximum),
  * `required`, optional `default` (which must itself pass validation).
* `script`: the body. It refers to parameters only by variable name
  (for example `"$RB_HOST"`), never by textual placeholder substitution.

Unknown fields, undeclared parameters, duplicate or missing required
parameters, and any validation failure reject the run before anything is sent
to the target.

## Injection-safe rendering model

Parameters are never concatenated into shell text. Options compared:

| Option | Description | Assessment |
|---|---|---|
| A | Per-interpreter quoting with a strict character allowlist, substituted into script text | Simple for authors, but safety depends on per-shell quoting rules (sh, bash, PowerShell, SQL); one mistake is an injection |
| B | No text substitution: parameters delivered as environment variables, argv elements or bound query parameters; the script refers to them by variable name | Removes the injection class by construction; less convenient for plain text scripts |
| C | B by default, A only for interpreters that cannot bind, per-runbook opt-in | The opt-in is controlled by the runbook author, the party being constrained |

**Decision (see Security decisions): B only.** Text substitution is not
permitted at all in the first release. Interpreters that cannot take bound
input are not supported until a later, separately reviewed decision.

Delivery rules:

* Environment variable names get a fixed, namespaced prefix and must match
  `^[A-Z][A-Z0-9_]*$`. Names that collide with dangerous variables (`PATH`,
  `LD_PRELOAD`, `LD_LIBRARY_PATH`, `IFS`, `BASH_ENV`, `ENV`, `SHELLOPTS`,
  `PS4`, `PYTHONPATH`, and similar) are rejected at definition time.
* Values containing NUL or control characters are rejected.
* argv and bound-query delivery use the interpreter's native binding only.

## Source of runbooks

* Git repository, referenced by a pinned **full 40-hex commit SHA**. Branches,
  tags, short SHAs and any floating ref are rejected.
* The fetch is performed by the controller side only, over verified TLS or SSH
  with host key or CA verification and no trust-on-first-use.
* Limits: maximum total size, maximum file count, overall timeout. No
  submodules, no symlinks, no hooks, no clone-time scripts; nothing from the
  repository other than the declared runbook file is ever executed.
* Per run, record the commit SHA and the SHA-256 of the exact script bytes;
  re-verify the hash immediately before execution (TOCTOU). A mismatch is
  refused.
* Signature verification of commits is a possible future option, not in v1.

## Execution

* A run executes only through an existing target session (for example an SSH
  target). There is no new execution path and no new credential handling, so
  recording, masking and guardrails apply unchanged.
* A run requires an access request and approval by default. The approval is
  bound to the commit SHA, script hash, a canonical hash of the parameter
  values, requester, target and session; it is single use, its TTL is capped by the
  access-request maximum, and the requester cannot self-approve.
* Authorization uses dedicated actions `runbooks:create|read|update|delete|list|execute`
  at the owning scope. `*` grants must not silently cover them for roles that
  exist at upgrade. Child scopes may only add runbooks, never override a
  parent's.

### How the run goes through the session

The controller hands the worker the rendered invocation and the approval id in
the session input. The worker runs exactly that, and nothing the client sends
becomes part of it:

* the client may open one session channel and send one `exec` request with a
  fixed placeholder command; every other channel, request, global request or
  command is refused;
* each parameter is sent to the target as an SSH `env` request (`RB_<NAME>`),
  and the pinned script bytes are the command of one `exec` request;
* the target's SSH server must accept these variables (`AcceptEnv RB_*`). If
  it refuses one, nothing runs;
* client input (stdin) is not forwarded;
* guardrails, masking and recording apply to this exec request like any other,
  so a script longer than the guardrails command limit, or with control
  characters other than tab and line feed, is blocked on a guarded target.

The `env` delivery and placeholder command are how this RFC proposes to meet the
owner's decision; they are not part of it.

Status: the worker side of this is built. The session input is a message of its
own, `SshRunbookSessionInput`, so a worker that does not know it refuses the
session. The invocation in it is encrypted to the worker and names its session.
A worker lets a session run once. The controller can build this input, after
fetching and verifying the script again (`internal/runbook/dispatch`), but does
not send it yet; when it does, it must also authorize the session for a single connection, since
a worker does not see runs on other workers. A session recording, where the
target has one, holds the script and the `RB_` variables with their values.
Live observers see no output of a run: a run has no terminal, and only terminal
output is offered to them.

Between request and start the parameter values are kept encrypted with the
project's database key (`internal/runbook/paramstore`). The database deletes
them when the approval is denied or used, and a controller job deletes those of
lapsed approvals. The store takes at most 64 parameters and refuses control,
format and variation selector characters. Nothing stores a value yet. Before anything does:
only the requester and the deciders of that request may read the values, each
once and audited by name; approvers see the values, the defaults, the commit and
the target; the approval binding is recomputed from the decrypted values; and no one
approves their own run.

`internal/runbook/runaccess` applies the rules on who may read and decide: the
requester and the deciders only, each shown the values once and audited, no
decision on your own run, and no approval without having seen the values.
`internal/runbook/runrequest` puts it together for one ssh session: it shows
the defaults, commit and target, works out the binding again from the stored
values before a run is shown, approved or started, checks that the stored
project is the target's project, holds only an HMAC of the binding keyed from
the project's database key, and uses an approval up when it starts. A moderated
session gets no run.

When a worker asks to authorize a connection of a session with a run, the
controller gives it that run, encrypted to the worker, or refuses the
connection: before approval, a second time, and when the target has neither a
host key policy nor an injected credential, since the worker would only relay
such a session. Each start and refusal is audited, and no run starts while audit
events are off. The API asks for the `execute` action to request a run and
`approve` to decide one; neither comes with `actions=*`. The worker the run was
sent to reports how it ended, and the finished event holds that outcome
(`success`, `failure`, `unknown` or `not_run`), not the exit status itself.

## Audit

Events: run requested, started, finished (with exit status), refused. Fields:
runbook id, commit SHA, script hash, parameter **names only**, principal id,
target id, session id, outcome, time.

Forbidden in events, errors, logs, metric labels and panics: parameter values
and any hash of an individual value (low-entropy values are recoverable from a
hash). The canonical parameter hash used for approval binding lives only in
the approval record. Panics are recovered without printing parameter values.

## Threat table

| Threat | Resisted? |
|---|---|
| Parameter value injected into script structure | Resisted (binding only, validation, golden tests) |
| Floating ref or force-push swapping reviewed content | Resisted (pinned SHA, hash check before execution) |
| Parameter values leaking through audit | Resisted (names only) |
| Runbook execution bypassing recording, masking or guardrails | Resisted (only via existing target session) |
| Non-conforming input reaching the executor | Resisted (fail closed validation) |
| Approval replay or reuse for another run | Resisted (binding, single use, TTL) |
| Script body that itself evals or expands a variable unsafely (`eval "$P"`, `sh -c "$P"`, string-built SQL) | **Not resisted**; static lint is a tripwire only |
| Compromised repository admin landing a new reviewed-looking commit | **Not resisted** |
| Compromised approver | **Not resisted** |
| Secrets inside a script body | **Not resisted** (masking is best effort) |

## Security decisions

Recorded from the `Security decision (security reviewer)` comment on epic #89.

1. Option C tightened: parameters are never substituted into script text;
   delivery is by binding only (environment variables, argv, bound query
   parameters). Option A and a per-runbook opt-in to it are rejected for v1.
2. Definition format declares each parameter with type, mandatory RE2 regex or
   enum list, and max length; any validation failure rejects the run.
3. Static lint at definition time rejects (or requires an explicit, documented
   lint-pass marker recorded in audit) script bodies with known unsafe
   re-evaluation patterns (`eval`, `sh -c "$..."`, unquoted parameter
   expansion). The documentation must state that lint is a tripwire, not a
   guarantee.
4. Git source: pinned full SHA, verified transport, size and file-count
   limits, hash recorded and re-verified before execution.
5. Approvals bound as above; the approval-binding parameter hash is not in
   audit events.
6. Audit carries names only, never values or per-value hashes.
7. Execution only via an existing target session; dedicated `runbooks:*`
   actions that wildcard grants do not silently cover.
8. Enforcement-first: nothing may accept runbooks until the renderer,
   validator and executor exist and are tested in the same release.
9. Recover from panics without printing parameter values.

Testable acceptance criteria: a value with shell metacharacters, quotes,
newlines, `$()`, backticks, `;`, SQL fragments or NUL is delivered only as an
opaque bound value and the script argv/structure is byte-identical to a run
with a benign value (golden test); values failing type, regex, enum or length
are rejected before any bytes reach the target; reserved variable names are
rejected; a branch, tag or short SHA is rejected; a script-hash mismatch is
refused; canary values never appear in events, errors or logs; an approval
cannot be reused for another run, twice, or after TTL; self-approval is
rejected; existing wildcard roles do not gain `runbooks:*`.

## API create and update take only the pin (binding security decision on #279)

The API that will create and update runbook definitions takes a repository
reference only. It never fetches, accepts or returns script bytes.

* `commit_sha` must be a full 40-hex SHA and `script_path` must pass the source
  path validation. Short SHAs, branches and tags are rejected, with errors that
  do not echo script data.
* The repository reference must resolve to an operator-configured allow-list of
  repository identifiers; it is never a free-form client URL.
* The proto has no script body field and no free-form client URL. Fields that
  are not enforced are rejected, and run/execute RPCs answer "not yet
  supported".
* A definition stored without a verified script hash is **unverified** and can
  never be approved or run. Changing `commit_sha` or `script_path` on update
  resets a definition to unverified. Run and approval binding refuse unverified
  definitions (fail closed).
* Every RPC needs an explicit `runbooks:*` grant; wildcard grants do not cover
  runbooks. Cross-scope reads answer not found.
* Each write emits an audit event with the runbook id, commit SHA, parameter
  names and principal only: no script and no parameter values.
* No outbound network access in the handler or repository. A production fetcher
  that verifies and records the script hash needs its own security decision and
  gates any run support.

Not resisted: a compromised repository admin landing a new commit that a
reviewer then approves, and a compromised controller operator.

10. Owner decision (2026-12-27, recorded on epic #89): a run requires approval
    by default, bound to the commit, script hash, parameters, requester, target
    and session. The RFC is approved for building with that change. Decisions 1
    to 9 stand, including that runs go only through an existing target session,
    that the controller alone fetches from Git and that `runbooks:execute` is a
    dedicated action wildcard grants do not cover.

11. Owner decision (2026-12-27, recorded on epic #89). Git fetcher: controller
    only, HTTPS or SSH with certificate or host key verification and no trust on
    first use, an operator-configured allow-list of repositories, the guarded
    dialer, `env://`/`file://` credential references, size, file-count and time
    limits, no submodules, symlinks or hooks, and the script hash recorded and
    re-checked before each run. Execution: the controller hands the worker the
    rendered invocation and approval id in the session input, and the worker
    runs exactly that as one exec request and refuses any other channel.

## Open security questions

For the security reviewer; the formal decision on #89 already covers the main
design, these remain:

1. Future support for interpreters without binding (for example PowerShell
   scripts): is any safe design acceptable, or should they stay unsupported?
2. Commit signature verification: required, optional, or out of scope, and
   which trust roots.
3. Lint strictness: reject-only, or allow the documented lint-pass marker, and
   who may set it.
4. Whether bound SQL delivery needs its own review before the SQL slice.

## Rollout slicing

Each slice follows the enforcement-first rule: nothing accepts runbooks before
the code that validates and executes them exists.

1. This RFC (docs only).
2. Pure-Go renderer and validator: definition parsing, parameter validation,
   binding delivery, lint, with golden and canary tests. Not wired.
3. Git source fetcher with pinned SHA and hash recording, using fakes. Not
   wired.
4. Storage, API and CLI (needs protobuf tooling). The API must reject creation
   with a clear "not yet supported" error until slice 5 has merged.
5. Execution through a target session, audit events, approval binding and
   documentation; only here may runbooks be enabled.
