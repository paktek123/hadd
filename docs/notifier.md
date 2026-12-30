# `notifier` controller configuration

The `notifier` stanza tells a controller where to send approval notifications
for just-in-time access requests: a signed webhook, Slack, Microsoft Teams or
email. Each destination is one labelled block in the controller configuration
file. Notifications are sent after a request transition has been committed, and
delivery is best-effort: a failed notification never changes the request.

## Business case

Access requests only help if the people who must review them see them quickly.
Without notifications, an approver has to poll the console or the CLI, requests
wait for hours, engineers work around the process, and the audit trail shows
approvals that happened long after the need. With notifications, the review
channel the team already watches receives a message when a request is created,
and the requester's team hears when it is approved, denied, expired,
cancelled or revoked.

- Security and compliance teams get a prompt, reviewable approval step, which
  supports an access-approval control, without asking approvers to learn a new
  tool.
- Platform and SRE teams on call can approve access during an incident from the
  chat channel or the inbox they already use.
- Engineering managers see the flow of requests for their teams.
- Auditors can match a notification to the request id in the audit log.

The messages carry only the event kind, the request id, the scope id and a
timestamp (webhook, Slack, Teams) or the kind and the request id (email). They
never carry the justification, the user or the target, so a chat channel or
mailbox does not become a second copy of sensitive request data. The one
exception is a Slack or Teams destination with a
[chat callback](#approve-or-deny-from-slack-or-microsoft-teams).

## What an organisation uses it for

1. **Small team, one approver.** A five-person platform team uses a Slack
   channel. When an engineer requests production access, the lead sees the
   message, opens the console and approves. The outcome is minutes, not hours,
   of waiting.
2. **Large organisation, several channels.** A security team sends only
   `requested` events to a Teams channel for reviewers, while a second
   destination sends only `approved` and `denied` events to a team channel so
   requesters know the result.
3. **Ticketing or SIEM integration.** An operations group points a generic
   `webhook` destination at an internal service. The service verifies the
   HMAC signature and creates a ticket for each `requested` event.
4. **Incident response.** During an outage the on-call engineer requests
   access. An `email` destination notifies the incident commander's mailbox, who
   approves from a phone.
5. **Audit review.** An auditor asks for evidence that approvers were told about
   each request. The notification message contains the request id, which is
   matched against the access request audit events.
6. **Noise control.** A busy organisation sets `events = ["requested"]` on the
   shared channel so approvals and expirations do not flood it.

## Examples

All examples are controller configuration (HCL). The controller needs no grant
for this: it is read at startup.

### Webhook

```hcl
notifier "ticketing" {
  type   = "webhook"
  url    = "https://tickets.example.com/hooks/boundary"
  secret = "env://NOTIFY_SECRET"
}
```

Each delivery is an HTTPS POST with a JSON body of the event fields `type`,
`request_id`, `scope_id`, `timestamp` and `summary`, and two headers:
`X-Boundary-Timestamp` (unix seconds) and `X-Boundary-Signature`
(`v1=<hex hmac-sha256>` over `v1:<timestamp>.<body>`, keyed with the secret).
A receiver recomputes the HMAC and rejects stale timestamps. Redirects are not
followed.

### Slack and Teams

```hcl
notifier "ops-slack" {
  type   = "slack"
  url    = "https://hooks.slack.com/services/<path>"
  secret = "file:///etc/hadd/notify-secret"
}

notifier "reviewers-teams" {
  type   = "teams"
  url    = "https://example.webhook.office.com/<path>"
  secret = "env://TEAMS_SECRET"
  events = ["requested"]
}
```

Slack receives a header, the summary, request, scope and type fields and a
timestamp; Teams receives an adaptive card with the same content. Text is
escaped so a summary cannot inject mentions or markdown.

### Choosing events

```hcl
notifier "results" {
  type   = "webhook"
  url    = "https://results.example.com/hook"
  secret = "env://NOTIFY_SECRET"
  events = ["approved", "denied"]   # requested, approved, denied, expired, cancelled, revoked
}
```

Omitting `events` sends every access request kind. The filter is applied per
destination.

### Guardrail command reviews

A destination is told that a command waits for [review](masking-and-guardrails.md#command-reviews)
only when its `events` name `review_requested`:

```hcl
notifier "command-reviewers" {
  type   = "slack"
  url    = "https://hooks.slack.com/services/<path>"
  secret = "env://NOTIFY_SECRET"
  events = ["review_requested"]   # add "requested" to get access requests too
}
```

The message has the type `guardrail_review.requested`, the review id, the
project id, a timestamp and a fixed sentence. It never has the command, the
rule, the user or the target, and it has no buttons: decide the review with
`hadd guardrail-reviews` or the web UI. An email has the review id and the
command to read it. One message is sent when a review is recorded; running the
same command again while it waits sends nothing.

Reviews from `require_review` rules and from
[AI analyzer](ai-analyzer.md#approvals) `require_approval` rules are both
announced. Delivery is in the background and never delays or changes the answer
to the worker. A delivery that fails after the usual attempts, or more than 32
at once, is recorded as a system event with the review id only. As for every notifier,
`access_requests` must be enabled.

### Refusals (fail closed)

Each of these stops the controller from starting, and the error text never
contains the URL or the secret (for example
`notifier "ops-slack": unknown or unsupported keys [skip_verify]`):

```hcl
notifier "bad" { type = "slack", url = "http://hooks.example.com/x", secret = "env://S" }   # not https
notifier "bad" { type = "slack", url = "https://hooks.example.com/x", secret = "inline-secret-value" }  # inline secret
notifier "bad" { type = "slack", url = "https://hooks.example.com/x", secret = "env://S", skip_verify = true }  # unknown key
notifier "bad" { type = "slack", url = "https://hooks.example.com/x", secret = "env://S", events = [] }  # empty list
```

An empty list gives `notifier "bad": events must not be empty; omit it to receive all kinds`.
A duplicate label gives `duplicate notifier "<name>"`.

### Walk-through: Slack approvals

1. Put the shared secret (at least 16 bytes) in the controller environment:
   `export NOTIFY_SECRET=<token>`.
2. Add the `ops-slack` block above and an enabled `access_requests` block to the
   controller configuration:

   ```hcl
   access_requests {
     enabled = true
     max_ttl = "1h"
   }
   ```

   Start the controller. Expected result: the controller starts and the access
   request API is registered. A `notifier` block without an enabled
   `access_requests` block stops startup with
   `notifier: requires an enabled access_requests stanza`, and so does an
   invalid notifier setting. If the secret cannot be read or is too short, the
   controller starts but the API is not registered and a fixed-reason system
   event is written.
3. A user runs `hadd access-requests create ...`. Expected result: the request is
   created and the channel shows a message of type `access_request.requested`
   with the request id.
4. An approver approves the request. Expected result: the channel shows the
   approval message for the same request id (if `events` allows `approved`).

## Approve or deny from Slack or Microsoft Teams

A `chat_callback` block lets approvers answer a request from Slack or Teams.
The design, including what it does not resist, is in
[rfc/notifications.md](rfc/notifications.md). **Whoever administers the Slack
workspace or Teams tenant, or holds the signing secret or security token, can act
as any mapped approver.** Leave callbacks unconfigured if that is not
acceptable.

### Slack

1. Create a Slack app with an incoming webhook for the reviewers channel (the
   `notifier`). Turn on *Interactivity* and set its request URL to
   `https://<controller API address>/v1/chat-callbacks/reviewers`. An app has one
   request URL, so it serves one callback. Keep the app's signing secret.
2. Add to the controller configuration, next to `access_requests`:

   ```hcl
   notifier "reviewers-slack" {
     type   = "slack"
     url    = "https://hooks.slack.com/services/<path>"
     secret = "env://NOTIFY_SECRET"
   }

   chat_callback "reviewers" {
     provider = "slack"
     notifier = "reviewers-slack"
     secret   = "env://SLACK_SIGNING_SECRET" # or file:///abs/path

     user {
       workspace = "<workspace id, T...>"
       chat_user = "<member id of the approver, U...>"
       user_id   = "u_1234567890"
     }
   }
   ```

3. Messages about new requests on that destination also show the requester id,
   the target ids and the duration, with **Approve** and **Deny** buttons. There
   is no Approve button when the request cannot be shown in full.
4. An approver presses a button. **Slack shows nothing back:** hadd does not call
   any URL taken from the request. Check the request with
   `hadd access-requests read`, or send `approved` and `denied` notifications to
   the channel.

### Microsoft Teams

1. In Teams, create an incoming webhook for the reviewers channel (the
   `notifier`) and an outgoing webhook in the same team, with the callback URL
   `https://<controller API address>/v1/chat-callbacks/reviewers`. Keep the
   security token Teams shows.
2. Add to the controller configuration, next to `access_requests`:

   ```hcl
   notifier "reviewers-teams" {
     type   = "teams"
     url    = "https://example.webhook.office.com/<path>"
     secret = "env://TEAMS_SECRET"
   }

   chat_callback "reviewers" {
     provider = "teams"
     notifier = "reviewers-teams"
     secret   = "env://TEAMS_OUTGOING_TOKEN" # or file:///abs/path

     user {
       workspace = "<Entra tenant id>"
       chat_user = "<Entra object id of the approver>"
       user_id   = "u_1234567890"
     }
   }
   ```

3. Messages about new requests on that destination also show the requester id,
   the target ids and the duration.
4. An approver mentions the outgoing webhook and types `approve <request id>` or
   `deny <request id>`. The reply says only whether the decision was recorded.

### Both

The mapped user needs the same explicit grants as through the API: `approve` on
`type=access-request` and every requested grant to approve, and both `approve`
and `deny` to deny. Nobody can decide their own request. To withdraw chat
approval, remove the `user` block or the grant and restart the controller.

What to expect:

- The callback is served only over TLS terminated by the controller. Behind a
  proxy that forwards plain HTTP, every call is refused with `403`.
- Approving works only on the controller that delivered the message, and only
  until it restarts. Otherwise it is refused (Teams replies "not permitted"):
  decide through the CLI or API. Denying has no such limit.
- A request for more than 20 targets, or one that cannot be listed by target id,
  cannot be approved from chat.
- Audit events must be enabled (`events { audit_enabled = true ... }`). With
  them off, a callback is refused: the access request API is not registered.
- A request that fails authentication (bad signature, stale, replayed or
  malformed) writes a system event with the callback name and a fixed reason.
- A secret that cannot be read, or a token that is not valid, leaves the access
  request API unregistered and writes a fixed-reason system event.
- Each callback accepts 5 requests a second (burst 20), counted before
  authentication.
- Every authenticated call that reaches a decision is written to the audit log
  first, with ids only. If it cannot be written, nothing changes.

## Email

`type = "email"` sends a fixed-content message over SMTP for each access
request notification .

```hcl
notifier "mail" {
  type               = "email"
  host               = "smtp.example.com"
  port               = 465
  tls_mode           = "implicit"            # or "starttls"; mandatory, no default
  from               = "boundary@example.com"
  to                 = ["ops@example.com"]
  username           = "mailer"              # optional
  password           = "env://SMTP_PASSWORD" # env:// or absolute file://, never inline
  controller_address = "https://boundary.example.com"
  events             = ["requested"]         # optional kind allow-list
}
```

Operator checklist:

- `tls_mode` is required. There is no plaintext mode and no key to skip
  certificate verification; TLS 1.2 or later and the host name are always
  checked, and authentication happens only after TLS.
- The password is only an `env://` or absolute `file://` reference. An inline
  password is rejected. Unknown keys (such as `skip_verify` or `url`) fail the
  load.
- The connection goes through the guarded dialer: loopback, private,
  link-local and metadata addresses are refused.
- `from`, `to` and `controller_address` come only from this stanza. Messages
  use fixed templates and carry only the kind and the request id (no
  justification, user or target text).
- Each destination has a rate limit (30 messages per minute, burst 10); excess
  messages are dropped. All email destinations of a controller also share one cap
  (60 messages per minute, burst 20); a message must pass both. Three consecutive failures write one fixed-reason
  system event (destination index and recipient count only), then at most one
  per 10 minutes.
- Invalid email settings stop the controller from starting. If the settings are
  valid but the destination cannot be built (an unreadable password reference),
  the controller does not register the access-request API and writes a
  fixed-reason system event (fail closed); the controller itself keeps running.
- Email is configured only here: there is no API, CLI or database setting.

An email message has one of six fixed subjects, for example
`Boundary access request: review needed` (kind `requested`),
`Boundary access request: approved`, `... denied`, `... expired` and
`... cancelled`, `... revoked`, a one-sentence body such as
`An access request was approved.`, and a `Link:` line built from
`controller_address`. At most 10 recipients are allowed in `to`.

### Email walk-through

1. Store the SMTP password where the controller can read it:
   `export SMTP_PASSWORD=<password>`.
2. Add the `mail` block above, plus the `access_requests` block shown earlier,
   and start the controller. Expected result: the controller starts and the access request API is registered.
3. Create a request. Expected result: each address in `to` receives
   `Boundary access request: review needed` with a link to the request on
   `controller_address`.
4. Misconfigure `tls_mode` (leave it out). Expected result: the controller does
   not start; the error says the email settings were rejected.

## Configuration reference

| Key | Types | Default | Limits | Example |
|---|---|---|---|---|
| `type` | string | none (required) | `webhook`, `slack`, `teams`, `email` | `"slack"` |
| `url` | string | none (required, not for email) | https, no userinfo | `"https://hooks.example.com/x"` |
| `secret` | string | none (required, not for email) | `env://NAME` or absolute `file://`; at least 16 bytes | `"env://NOTIFY_SECRET"` |
| `events` | list of string | all access request kinds | `requested`, `approved`, `denied`, `expired`, `cancelled`, `revoked`, `review_requested` (never sent unless listed); no empty list, no duplicates | `["requested"]` |
| `host` | string | none (email) | valid DNS host, at most 253 bytes | `"smtp.example.com"` |
| `port` | number | none (email) | 1 to 65535 | `465` |
| `tls_mode` | string | none (email, required) | `implicit` or `starttls` | `"implicit"` |
| `from` | string | none (email) | one address, at most 254 bytes | `"boundary@example.com"` |
| `to` | list of string | none (email) | 1 to 10 distinct addresses | `["ops@example.com"]` |
| `username` | string | none (email, optional) | | `"mailer"` |
| `password` | string | none (email) | `env://NAME` or absolute `file://` | `"env://SMTP_PASSWORD"` |
| `controller_address` | string | none (email) | https URL | `"https://boundary.example.com"` |

## Security and audit

- Destinations are dialled through the guarded dialer: loopback, private,
  link-local and metadata addresses are refused, and redirects are not followed.
- TLS is always verified; there is no option to turn that off.
- Secrets are only references (`env://`, `file://`); error text, logs and
  events never contain the URL, secret, host or recipient addresses.
- Webhook bodies are signed (`X-Boundary-Signature`).
- A repeated email failure writes a system event with the destination index and
  recipient count only. Failure to build the destinations writes a fixed-reason
  system event and the access request API is not registered.

## Limits

- At most 32 `notifier` blocks; more stops startup with
  `at most 32 notifier blocks are supported`.
- Webhook defaults: 10 s timeout (hard maximum 30 s), 3 attempts (hard maximum
  5), 16 KiB body (hard maximum 64 KiB).
- Email: 30 messages per minute per destination (burst 10) and 60 messages per
  minute across all email destinations (burst 20); excess messages are dropped.
  Guardrail command reviews are counted apart from access requests, with the
  same limits.
- Delivery is best-effort. A failed notification never changes request state.
