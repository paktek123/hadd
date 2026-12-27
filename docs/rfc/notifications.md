# RFC: Approve or deny access requests from Slack and Microsoft Teams

Status: Draft, awaiting independent security review
Tracking: epic #90, issue #935
Implemented by: nothing yet. No endpoint, option or button exists or may be
accepted until the enforcing code exists (see Rollout slicing).

## Summary

An approver can approve or deny a just-in-time access request
(`docs/rfc/access-requests.md`) from the chat channel where the notification
arrived. The chat service calls hadd over HTTPS. hadd authenticates the call,
maps the chat user to a hadd user, and applies the same rules as the API.

The owner approved this on 2026-12-27 (recorded on epic #90). It replaces the
earlier "no inbound approval callbacks or interactive buttons in v1" safeguard.
The other safeguards for outbound notifications (`docs/notifier.md`) stand. The
rest of this document is a proposal and is not the owner's decision.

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

## Mapping chat users to hadd users

* Only the controller configuration maps a (workspace or tenant, chat user id)
  pair to a hadd user id. Nothing the chat service sends, such as an email
  address, display name or handle, is used.
* The mapping is one to one. A duplicate on either side is a configuration
  error.
* An unknown workspace or user is refused. There is no default user and no
  automatic linking.

## Authorization

The callback calls the same access request service as the API, as the mapped
user, with that user's grants read at the time of the call:

* an explicit `approve` grant on `type=access-request` at the request's scope;
  wildcard grants do not count;
* the approver must hold every requested grant;
* no self-approval;
* the request must be pending.

A user who no longer exists or has been deactivated is refused. Approval grants
the requested duration. If the grants cannot be read, the call is refused.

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
| Approver deciding without reading the request | **Not resisted** |

## Open questions for the security review

1. Notifications carry only the event kind, ids and a timestamp, so an approver
   must look the request up before deciding. May an interactive message also
   show the requester id, target ids and duration? Recommendation: ids and
   duration only, never the justification.
2. Should a callback be able to approve at all for targets the operator marks as
   sensitive? Recommendation: a later, separate option.
3. Is a per-controller replay memory enough, or must it be shared in the
   database?

## Rollout slicing

Nothing may be configurable before the code that enforces it exists.

1. This RFC.
2. Libraries, not wired: Slack verification and parsing; Teams verification and
   parsing; chat user mapping.
3. Library, not wired: the decision processor (mapping, grants, audit, service).
4. After the independent security review: the endpoint and its configuration
   stanza together, rejected as "not yet supported" until then.
5. Slack buttons on notifications, only for destinations with a working
   callback; `docs/notifier.md`.
