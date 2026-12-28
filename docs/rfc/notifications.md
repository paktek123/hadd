# RFC: Approve or deny access requests from Slack and Microsoft Teams

Status: Draft, revised after an independent security review; the revision awaits review
Tracking: epic #90, issue #935
Implemented by: rollout steps 1 to 5 for Microsoft Teams (see
[../notifier.md](../notifier.md)). Slack buttons do not exist yet, so a Slack
callback is refused.

## Summary

An approver can approve or deny a just-in-time access request
(`docs/rfc/access-requests.md`) from the chat channel where the notification
arrived. The chat service calls hadd over HTTPS. hadd authenticates the call,
maps the chat user to a hadd user, and applies the same rules as the API.

The owner approved this on 2026-12-27 (recorded on epic #90). It replaces the
earlier "no inbound approval callbacks or interactive buttons in v1" safeguard.
The other safeguards for outbound notifications (`docs/notifier.md`) stand. The
rest of this document is a proposal and is not the owner's decision. It includes
the changes the independent security review of 2026-12-27 required (recorded on
pull request #938).

## What changes in trust

Today a decision needs a hadd token. With callbacks, the chat service states who
decided. Whoever administers the chat workspace, or holds the signing secret,
can therefore act as any mapped approver. Operators who do not accept this do
not configure callbacks, which are off by default.

## Endpoint

* One path per configured callback, served only on the API listener, only over
  TLS. An unconfigured name answers like any unknown path.
* `POST` only. The body is capped at 64 KiB and read once; the signature is
  checked over those raw bytes before anything is parsed.
* Each callback has a request rate limit. A request over it is refused.
* The signature authenticates the chat service, not the person. No hadd token,
  cookie or session is created.

## Authenticating the chat service

The signing secret is given as an `env://` or `file://` reference and never
appears in an error, a log line or an audit event. A missing or short secret
stops the callback from being registered.

### Slack

Slack sends a button press to the app's interactivity URL.

* `X-Slack-Signature` is `v0=` and the hex HMAC-SHA256 of
  `v0:<X-Slack-Request-Timestamp>:<raw body>`, compared in constant time.
* A timestamp more than 5 minutes from the controller clock is refused.
* A signature already seen inside that window is refused.
* The body is form encoded with one `payload` field. Only `type`
  `block_actions` with exactly one action is accepted. `action_id` is
  `hadd_approve` or `hadd_deny`; `value` is the access request id.
* The workspace is `team.id` and the person is `user.id`.
* hadd does not call `response_url` or any other URL taken from the request.

### Microsoft Teams

Teams outgoing webhooks support no button that calls back (cards may only open a
URL), so the approver mentions the webhook and types `approve <request id>` or
`deny <request id>`. Interactive cards would need a registered bot and token
validation; that is out of scope and needs its own design.

* The `Authorization` header is `HMAC ` and the base64 HMAC-SHA256 of the raw
  body, keyed with the base64-decoded security token, compared in constant time.
* There is no signed timestamp header. The message timestamp and id inside the
  signed body are used: older than 5 minutes is refused, and an id already seen
  is refused. A message without both is refused.
* The tenant is `channelData.tenant.id` and the person is `from.aadObjectId`.
* The text must be exactly one command and one request id after the mention is
  removed. Anything else is refused.

The replay memory is per controller. A replay sent to another controller can
only repeat the same decision by the same person, and the request state machine
accepts one decision.

## What an approver must see

Today a notification carries the event kind, the request id, the scope id and a
timestamp. That is not enough to approve: the approver would not know who is
asking, for which targets or for how long.

* Approving from chat is offered only with a message that shows the requester
  id, every target id (or that it is all targets of the scope), the scope id and
  the duration.
* The message never carries the justification, names or grant strings. The
  action is always `authorize-session` today, so it needs no field.
* If the target list cannot be shown in full, the message has no Approve button:
  only the request id and a link built from the operator's
  `controller_address`.
* Teams approvers type the command, so the Teams notification must carry the
  same fields. A Teams callback refuses `approve` for a request whose
  notification could not show them in full.
* Deny may be offered with ids only.
* These fields are added only to destinations that have a configured callback.
  Other destinations are unchanged.

## Mapping chat users to hadd users

* Only the controller configuration maps a (workspace or tenant, chat user id)
  pair to a hadd user id. Nothing the chat service sends, such as an email
  address, display name or handle, is used.
* The mapping is one to one. A duplicate on either side is a configuration
  error.
* The reserved ids `u_anon`, `u_auth` and `u_recovery` are a configuration
  error.
* An unknown workspace or user is refused. There is no default user and no
  automatic linking.

## Authorization

The callback calls the same access request service as the API, as the mapped
user, with that user's grants read at the time of the call:

* to approve, an explicit `approve` grant on `type=access-request` at the
  request's scope;
* to deny, an explicit `deny` grant as well as the `approve` grant, as through
  the API (the handler requires `deny`, and the service requires the approver
  authority that `approve` gives);
* wildcard grants do not count;
* to approve, the approver must hold every requested grant;
* no self-approval;
* the request must be pending.

A user who no longer exists is refused. Approval grants the requested duration.
If the grants cannot be read, the call is refused.

hadd does not yet store a deactivated state on users (`docs/rfc/scim.md`, order
of work step 3). Until it does, removing the mapping or the grant is how chat
approval is withdrawn. Once the state exists, the lookup must read it and refuse
a deactivated user.

## Audit

The callback record is written with `event.WriteAudit` before the decision is
applied. If it cannot be written, nothing changes. Refused calls with a valid
signature are recorded too.

Allowed fields: callback name, provider, request id, hadd user id (when mapped),
decision, outcome and a fixed reason code. Never: the request body, the
signature, any secret, chat names or message text.

## Replies

A bad or missing signature, a stale or replayed message and a malformed body get
`401` with no body. After authentication, the reply says only that the decision
was recorded or that it was not permitted; it carries no request details and
does not say which check failed.

## Threat table

| Threat | Resisted? |
|---|---|
| Forged call from someone without the signing secret | Resisted (HMAC over raw body) |
| Replayed call | Resisted (timestamp window, replay memory, one decision per request) |
| Chat user claiming another person's email or name | Resisted (mapping by id from configuration only) |
| Mapped user without the `approve` grant, or the requester | Resisted (same checks as the API) |
| Decision with no audit record | Resisted (audit first) |
| Chat workspace administrator acting as a mapped approver | **Not resisted** |
| Stolen signing secret | **Not resisted** (rotate it; decisions are audited) |
| Approving without knowing who asks, for what or for how long | Resisted (no Approve without those ids) |
| Approver deciding without reading the message | **Not resisted** |
| Caller without the secret using up a callback's rate limit | **Not resisted** (chat decisions are blocked; the API stays available) |

## Review answers to the open questions

1. An approver must see the requester id, target ids, scope id and duration (see
   "What an approver must see").
2. A "sensitive target" option can come later. Until then an operator who needs
   one must not configure callbacks.
3. A per-controller replay memory is acceptable. The signed timestamp bounds a
   replay to five minutes, a request takes one decision, and a replay carries
   the same person and command.

## Rollout slicing

Nothing may be configurable before the code that enforces it exists.

1. This RFC.
2. Libraries, not wired: Slack verification and parsing; Teams verification and
   parsing; chat user mapping.
3. Library, not wired: the decision processor (mapping, grants, audit, service).
4. Notification fields: destinations with a configured callback show the ids and
   duration above. This merges before any way to approve from chat.
5. After the independent security review: the endpoint and its configuration
   stanza together, rejected as "not yet supported" until then.
6. Slack buttons on notifications, only for destinations with a working
   callback; `docs/notifier.md`.
