# Just-in-time access requests

Just-in-time (JIT) access requests let a person ask for a specific, time-boxed
set of grants instead of holding them all the time. A requester names the
scope, the grants they need, how long they need them and why. A different
person who holds the approve grant for that scope approves or denies the
request. While a request is approved and unexpired, its grants are available
to the requester; afterwards they are not. Everything is driven through the
`hadd access-requests` commands, the Go SDK package `api/accessrequests` and
the controller's access-request API.

## Business case

**The problem.** Standing access is the default way people end up with more
privilege than they use. Engineers keep production grants "just in case", and
the people who must answer for that access (security and compliance teams,
auditors, engineering managers) have no record of why a given person held a
grant on a given day. Handing access out ad hoc over chat avoids standing
access but leaves no reviewable trail and depends on whoever is online.

**Who benefits.**

* Security and compliance teams get least-privilege access with an expiry that
  the system enforces, and audit events for every decision.
* Platform and SRE teams get a short path from an incident to the access they
  need, without a permanent grant.
* Engineering managers and auditors can see who asked for what, who decided and
  when, from identifiers and timestamps rather than from chat history.
* Developers get a defined way to ask, with a justification, instead of
  waiting for a manual grant change.

**Cost of not having it.** Grants accumulate and are rarely removed, access
decisions live in chat threads, and nobody can show afterwards that a specific
grant was approved by a specific second person for a bounded time. The feature
supports the kind of control that frameworks such as SOC 2, ISO 27001 or PCI DSS
ask for around least privilege and approval of access; using it does not make
an organisation compliant with any of them.

**Outcome.** Access is requested, approved by someone else, time-limited and
recorded. A requester can never approve their own request.

## What an organisation uses it for

1. **Incident response (small team).** A two-person SRE team gets paged. The
   on-call engineer creates a request for `authorize-session` on the production
   targets for one hour with the incident number as the justification. The
   other engineer approves. The grant lapses by itself when the hour ends.
2. **Routine production change (large organisation).** A developer needs read
   access to a production database for a change window. They request four
   hours; the owning team's lead approves. The change ticket and the
   `access-request.approve` audit event point at the same request id.
3. **Access review preparation (audit).** An auditor lists the requests in the
   production scope and reads each one: requester, approver, grants, duration,
   decision time and state, without needing the content of any session.
4. **Mistaken or abandoned request.** A requester asks for the wrong grant,
   cancels the request before it is decided and submits a corrected one. The
   cancelled request stays in the list as `cancelled`.
5. **Separation of duties.** A team lead files a request for themselves. The
   service refuses to let them approve it; a peer with the approve grant must.
   This is the same refusal an attacker who stole one account would meet.
6. **Contractor access.** A contractor asks for a single target for two hours
   with a justification naming the ticket. A manager denies the first request
   because the grant is too broad; the contractor files a narrower one.

## Examples

All examples assume `HADD_ADDR` and a token are already set up, and that the
controller runs with the `access_requests` stanza shown under
[Configuration reference](#configuration-reference). Ids are placeholders.

### Grants each role needs

Every access-request RPC needs a grant that names the `access-request` type and the action. The approve decision additionally requires an explicit
`approve` grant of the form shown below; wildcard type or action grants never
qualify as approver.

| Role | Grant string | Allows |
|---|---|---|
| Requester | `ids=*;type=access-request;actions=create,read,list,cancel` | create, read, list and cancel own requests |
| Approver | `ids=*;type=access-request;actions=read,list,approve,deny` | see requests in the scope, approve and deny them |

### Create

```
$ hadd access-requests create -scope-id p_1234567890 \
    -grant 'ids=*;type=target;actions=authorize-session' \
    -duration-seconds 3600 \
    -justification 'incident 42'
```

The duration can also be a duration string:

```
$ hadd access-requests create -scope-id p_1234567890 \
    -grant 'ids=ttcp_1234567890;type=target;actions=authorize-session' \
    -grant 'ids=ttcp_0987654321;type=target;actions=authorize-session' \
    -duration-seconds 2h \
    -justification 'change window, ticket 1234'
```

A request can only ask for access that is enforced: `-scope-id` must be a
project (`p_...`) and every grant must have exactly the action
`authorize-session`. Anything else is refused at create time, and a request
stored before this rule cannot be approved:

```
$ hadd access-requests create -scope-id o_1234567890 \
    -grant 'ids=ttcp_1234567890;type=target;actions=authorize-session' \
    -duration-seconds 1h -justification 'incident 42'
```

The API answers `InvalidArgument` with
`accessrequest: not yet supported: scope_id must be a project scope`. A grant
such as `ids=ttcp_1234567890;type=target;actions=authorize-session,read` gets
`accessrequest: not yet supported: grants[0] actions must be exactly authorize-session`.

Instead of writing the grant, name a target with `-target`, by its id or by a
[target alias](target-aliases.md). `-target` may be repeated and combined with
`-grant`. Each value adds the grant
`ids=<target id>;type=target;actions=authorize-session`:

```
$ hadd access-requests create -scope-id p_1234567890 -target prod-db -duration-seconds 1h
alias prod-db -> ttcp_1234567890
```

The command resolves the alias on your machine with your own token, prints the
`alias ... -> ...` line to stderr and sends only the target id. The request, the
approver and the audit log hold the id, so repointing the alias later changes
nothing. Resolving needs permission to read the target. An unknown alias, an
alias with no destination and a failed lookup all stop the command before any
request is sent, with the same message:
`Unable to resolve -target to a target id. Check the alias and your permission to read the target.`
A grant string given to `-target` is refused with
`-target takes one target id or target alias; use -grant for grant strings`.
An alias inside a `-grant` value is not resolved.

`-grant` may be repeated. `create` has no `-name` or `-description`. With
`-format json` the response carries these fields: `id`, `scope_id`,
`requester_id`, `grants`, `justification`, `duration_seconds`, `state`
(`pending`), `decided_by`, `version`, `created_time` and, once decided,
`decided_time` and `expiration_time`.

### Read and list

```
$ hadd access-requests read -id ar_1234567890
$ hadd access-requests read -id ar_1234567890 -format json
$ hadd access-requests list -scope-id p_1234567890
$ hadd access-requests list -scope-id p_1234567890 -format json
```

A requester sees only their own requests. A caller who holds the approve grant
for the scope sees every request in it. A request the caller may not see
is reported as `access request not found`.

To see the requests of many projects at once, list recursively from an
organisation or from `global`:

```
$ hadd access-requests list -scope-id o_1234567890 -recursive
$ hadd access-requests list -scope-id global -recursive -filter '"/item/state" == "pending"'
```

Only projects where you hold the `list` grant appear, and in each one the same
rule applies: all requests if you hold `approve` there, otherwise your own. The
result is `forbidden` when no scope under the given one may be listed. The
table output shows each request's scope id.

`list` accepts `-filter`, an expression over the fields of each item, for
example `-filter '"/item/state" == "pending"'`. An expression that cannot be
parsed is refused with `invalid filter`.

### Approve, deny and cancel

```
$ hadd access-requests approve -id ar_1234567890
$ hadd access-requests deny    -id ar_1234567890
$ hadd access-requests cancel  -id ar_1234567890
$ hadd access-requests approve -id ar_1234567890 -version 1
```

An approver who wants to grant less time than was asked passes
`-duration-seconds` to `approve`:

```
$ hadd access-requests approve -id ar_1234567890 -duration-seconds 30m
```

It can only shorten: a value longer than the requested duration is refused with
`invalid request` and the request stays `pending`. `duration_seconds` on the
request keeps the requested value; `expiration_time` shows when access ends.
The API field is `duration_seconds` on approve and the SDK option is
`accessrequests.WithDurationSeconds`. A controller older than this option
ignores the field and approves the full duration; the CLI reports that as an
error, and direct API callers should check `expiration_time`.

Without `-version` the command reads the request first and sends the version
it read (check and set). With `-version`, the value must equal the current
version or the server answers `version conflict`. `approve` and `deny` are for
approvers; `cancel` is for the requester.

### Revoke

```
$ hadd access-requests revoke -id ar_1234567890
$ hadd access-requests revoke -id ar_1234567890 -version 2
```

Revoke ends an approved request before its expiry. The result has `state`
`revoked`, and its grants no longer apply from the next authorization decision.
The caller needs the explicit grant and must be the requester (giving up their
own access) or an approver of the scope:

```
ids=*;type=access-request;actions=revoke
```

Only an approved, unexpired request can be revoked; anything else answers
`invalid request`. `revoked` is final.

### Refusals

| Situation | Result |
|---|---|
| Caller holds no explicit grant for the action | `forbidden` |
| Requester approves their own request | `forbidden` |
| Approver does not hold the requested grants (or only via wildcard) | `forbidden` |
| Scope that is not a project | `accessrequest: not yet supported: scope_id must be a project scope` |
| Grant that does not parse | `accessrequest: not yet supported: grants[0] does not parse` |
| Grant with any action other than exactly `authorize-session` | `accessrequest: not yet supported: grants[0] actions must be exactly authorize-session` |
| Missing grants, justification, scope or duration, or duration above the policy maximum | `invalid request` |
| Request already decided, cancelled, revoked or expired | `invalid request` |
| Stale or missing version on approve, deny, cancel or revoke | `version conflict` |
| Unknown id, or a request the caller may not see | `access request not found` |
| `access_requests` absent or `enabled = false` | the API is not registered and the commands report a server error; requests approved earlier grant nothing |

### Walk-through: incident access

1. Dana, on call, creates the request:
   `hadd access-requests create -scope-id p_1234567890 -grant 'ids=*;type=target;actions=authorize-session' -duration-seconds 1h -justification 'incident 42'`.
   The result has `state` `pending`.
2. Sam, who holds the approve grant, lists requests in the scope:
   `hadd access-requests list -scope-id p_1234567890`. The request is listed.
3. Dana tries `hadd access-requests approve -id <id>`: `forbidden`.
4. Sam approves: `hadd access-requests approve -id <id>`. The result has
   `state` `approved`, `decided_by` Sam's id, and an `expiration_time` one hour
   on.
5. When the time passes, the request moves to `expired` and its grants stop
   applying.

### Walk-through: end access early

1. An approved request `ar_1234567890` gives Dana access for eight hours.
2. The incident closes after one hour. Sam runs
   `hadd access-requests revoke -id ar_1234567890`. The result has `state`
   `revoked`.
3. Dana's next `authorize-session` that depended on the request is refused.

### Walk-through: abandoned request

1. A requester creates a request, then notices the grant is wrong.
2. `hadd access-requests cancel -id <id>` moves it to `cancelled`.
3. A later `approve` on it returns `invalid request`.

## Configuration reference

The optional `access_requests` block is parsed at startup
(`internal/cmd/config/access_requests.go`) and is disabled by default.

```hcl
access_requests {
  enabled = true
  max_ttl = "8h"
  # An unanswered request lapses after an hour (default 24h).
  pending_ttl = "1h"
}
```

| Key | Type | Default | Limits | Example |
|---|---|---|---|---|
| `enabled` | bool | `false` | When `false`, nothing is built, the API is not registered and approved requests grant nothing. | `true` |
| `max_ttl` | duration string | none | Required when `enabled` is `true`; at least 1 second; at most 7 days. Caps the requested duration: a longer one is refused at create (`invalid request`), and again at approve. | `"8h"` |
| `default_ttl` | duration string | none | Whole seconds, at least 1s, at most `max_ttl`. Used when a request names no duration. | `"1h"` |
| `pending_ttl` | duration string | `"24h"` | Greater than zero; at most 7 days. A request not decided within it can no longer be approved, denied or cancelled, and is marked `expired`. | `"1h"` |

Refusals at startup: `access_requests: unknown keys [...]`,
`access_requests: max_ttl is required when enabled`,
`access_requests: max_ttl must be greater than zero`,
`access_requests: max_ttl must be at least 1s`,
`access_requests: max_ttl must not exceed 168h0m0s`,
`access_requests: pending_ttl is not a valid duration`,
`access_requests: pending_ttl must be greater than zero`,
`access_requests: pending_ttl must not exceed 168h0m0s`, and
`access_requests: keys [...] are not yet supported (no enforcement exists)` for
`require_justification` (a justification is always required).

With `default_ttl`, a request that names no duration gets that duration:

```hcl
access_requests {
  enabled     = true
  max_ttl     = "8h"
  default_ttl = "1h"
}
```

```
$ hadd access-requests create -scope-id p_1234567890 \
    -grant 'ids=ttcp_1234567890;type=target;actions=authorize-session' \
    -justification 'incident 42'
```

The request shows `Duration Seconds: 3600`. Without `default_ttl` the same
command is refused. A `default_ttl` over `max_ttl` stops startup with
`access_requests: default_ttl must not exceed max_ttl`, and a value under 1s or
with a fraction of a second with
`access_requests: default_ttl must be a whole number of seconds, at least 1s`.

Request limits applied by the service: at most 64 grants, a justification of
at most 1024 bytes, a positive duration, and a pending request that is not
decided within `pending_ttl` (24 hours unless set) expires.

Each controller looks for due requests when it starts and then every minute.

## Security and audit

* Every RPC requires an `access-request` grant for the action; approving requires an explicit `approve` grant (`ids=*;type=access-request;actions=approve`), and wildcard type or action grants never qualify.
* The actor id comes from the verified authentication result. Anonymous and
  recovery-token callers are refused with one fixed error.
* A requester cannot approve their own request, and an approver must hold the
  requested grants themselves.
* Requests the caller may not see are reported as not found.
* Audit events: `access-request.create`, `access-request.approve`,
  `access-request.deny`, `access-request.cancel`, `access-request.revoke`,
  `access-request.expire`,
  `access-request.overlay-authorized` and `access-request.notify-failed`.
  Event fields are `Type`, `RequestId`, `RequesterId`, `ApproverId`, `Grants`,
  `At` and `NotAfter`.
* The events go to the audit sinks, not the system event stream, one record per
  event, with these fields in the request operation. A grant that is not in the
  `actions=authorize-session` form is written as `not-shown`. If the record
  cannot be written, the operation is refused. With audit events turned off in
  the `events` configuration, no record is written.
* With several controllers, two can sweep the same request at once, so an
  `access-request.expire` event can appear more than once for one request.
* The justification is untrusted text. It is never placed in an audit event or
  an error.

## Limits

* A session on a target named by an approved request ends no later than the
  request does, even if a standing grant would also allow it.
* Revoking does not end a session that was already authorized; it stops new
  authorizations. A revoke sends a `revoked` notification, and the user who
  revoked is recorded in the audit event.
* If the API cannot be registered (for example a configured notifier cannot be
  built), approved requests grant nothing until that is fixed. The controller
  writes the system events `access request API not registered` and
  `access request overlay not configured`.
* `list -recursive` is not paginated.
* Requests are accepted only in project scopes, for grants whose only action is
  `authorize-session`.
* A grant is written as `ids=...;type=...;actions=...` (`id=` also works), each
  key at most once, with no trailing `;`. A JSON grant, any other key or a
  repeated key is refused as not yet supported.
* At most 64 grants per request, a justification of at most 1024 bytes.
* `require_justification` is refused at startup.
