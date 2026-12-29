# `policy_engine` controller configuration

The `policy_engine` stanza points a controller at an external authorizer, for
example an OPA service or a custom decision service. After the built-in grants
allow a session request (`authorize-session`), the controller sends the
request details to the authorizer. The final decision is the AND of the grants
and the authorizer: the authorizer can deny, never grant.

## Business case

Grants answer "may this role do this action on this target". Many organisations
also need rules that grants cannot express: only from the corporate network,
only during an on-call window, only for targets that carry an approved
classification, or only while a ticket is open. Without a central decision
point those rules end up in scripts and spreadsheets, or are not enforced.

- Security and compliance teams keep one policy service, which supports an
  authorisation and change-control requirement, instead of copying rules into
  every role.
- Platform and SRE teams change the policy without redeploying the controller.
- Auditors see an audit event for each decision with the reason and the
  authorizer id.

The authorizer can only narrow access. A misconfigured or unreachable service
therefore causes denials, never extra access.

## What an organisation uses it for

1. **Network restriction.** A security team denies production sessions unless
   `source_ip` is inside the office or VPN range.
2. **On-call window.** An SRE manager allows access to production databases only
   while the user is on the rota; the policy service checks `request_time`.
3. **Target classification.** A regulated team allows `target_type` ssh only for
   hosts listed as approved in the policy data.
4. **Separation of duties.** A large organisation denies named users
   (`user_id`) from reaching targets that conflict with their other duties,
   using membership data the policy service already holds.
5. **Incident freeze.** During an incident the policy service answers
   `{"allow": false}` for all sessions in a scope (`scope_ids`) and the freeze
   is lifted by changing the policy, not the controller.
6. **Audit.** An auditor lists `authorize-session/deny/<reason>` events to see
   which requests the policy service refused.

## Examples

### Configuration

```hcl
policy_engine {
  authorizer_id = "opa"                          # labels audit events
  url           = "https://pdp.example.com/v1/authorize"
  secret        = "env://PDP_SECRET"             # or file:///abs/path
  timeout       = "2s"                           # optional
  cache_ttl     = "0s"                           # optional, deny-only cache
  # allow_private_cidrs = ["10.20.0.0/16"]       # optional, private authorizer
}
```

Set the bearer token before starting the controller:
`export PDP_SECRET=<token>` (at least 16 bytes).

### What the controller sends and expects

For each session request the grants allowed, the controller sends an HTTPS
`POST` with `Content-Type: application/json` and `Authorization: Bearer <secret>`.
The JSON body has the keys `principal_id`, `user_id`, `account_id`,
`group_ids`, `role_ids`, `target_id`, `target_type`, `scope_ids`, `host_id`,
`action`, `request_time` and `source_ip`. `scope_ids` holds the target's project and its organization.
`source_ip` is the client address the controller sees; `X-Forwarded-For` counts
only when the listener trusts the proxy that sent it, and a request with no client
address is refused. `group_ids` lists the groups and the OIDC and LDAP managed groups the user is a member of.
`role_ids` lists every role that applies to the user, assigned directly, through
a group or a managed group, or to the anonymous and authenticated-user
principals. Both are sorted id lists; if the controller cannot read them it
denies the request without calling the service. The service answers with a 2xx status and a JSON
object whose `allow` key is the literal `true` or `false`:

```json
{"allow": true}
```

Anything else denies: a non-2xx status, a body over 64 KiB, a body that is not
a JSON object, a missing or non-boolean `allow`, a timeout or a transport error.
The client only sees a generic forbidden error.

### An authorizer on a private address

The controller refuses to dial loopback and private addresses unless you list
them. To reach a policy service beside the controller or inside your network:

```hcl
policy_engine {
  authorizer_id       = "opa"
  url                 = "https://opa.internal.example.com:8181/v1/authorize"
  secret              = "env://PDP_SECRET"
  allow_private_cidrs = ["10.20.30.40/32"]
}
```

Each prefix must be inside `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`, and must not hold a cloud
metadata address. Anything else, including a `/0` wildcard, stops the
controller from starting. Link-local and metadata addresses cannot be allowed.
Every address the host name resolves to must be public or listed. TLS is still
required. Keep the list as narrow as the service needs: whoever holds a listed
address and a certificate for the host name decides what is allowed.

### Deny-only cache

```hcl
policy_engine {
  authorizer_id = "opa"
  url           = "https://pdp.example.com/v1/authorize"
  secret        = "file:///etc/hadd/pdp-secret"
  cache_ttl     = "3s"
}
```

A deny is remembered for the same input for up to `cache_ttl`, which protects
the authorizer from repeated denied requests. An allow is never cached. A cached
deny is audited like any other.

"Same input" means every field except `request_time`. A policy that depends on
the time can therefore keep denying for up to `cache_ttl` (at most 5 seconds)
after it would have started to allow. For example, with `cache_ttl = "3s"` a
user refused just before the on-call window opens can be refused for up to
3 seconds after it opens.

### Refusals (fail closed)

The controller refuses to start, with an error that never contains the URL or
the secret reference, when:

```hcl
policy_engine { authorizer_id = "Bad Id" ... }          # id must match ^[a-z0-9][a-z0-9_-]{0,63}$
policy_engine { ... secret = "inline-secret-value" }    # inline secrets are rejected
policy_engine { ... skip_verify = true }                # policy_engine: unknown or unsupported keys [skip_verify]
policy_engine { ... timeout = "10s" }                   # above the 5s maximum
```

A second `policy_engine` block fails with `too many policy_engine blocks (max 1, got 2)`.
A `timeout` or `cache_ttl` that is not a duration fails with
`policy_engine: timeout is not a duration`. If the secret cannot be read or is
shorter than 16 bytes the controller does not start. It also does not
start when the secret contains control characters; one trailing newline (LF or
CRLF) of a secret file is ignored.

### Walk-through: deny outside the office

1. The policy service denies when `source_ip` is outside `203.0.113.0/24`.
2. Add the `policy_engine` block, set `PDP_SECRET` and start the controller.
   Expected result: the controller starts.
3. A user with the right grants connects from the office. Expected result: the
   service answers `{"allow": true}` and the session is authorized; the audit
   event operation is `authorize-session/allow/allow`.
4. The same user connects from home. Expected result: the service answers
   `{"allow": false}`, the client sees a forbidden error and the audit event
   operation is `authorize-session/deny/deny`.
5. Stop the service. Expected result: requests are denied with
   `authorize-session/deny/error` (or `.../timeout`).

### Running it with Open Policy Agent

hadd sends the request as the whole JSON body and reads `allow` at the top of
the answer. OPA's [v0 data API](https://www.openpolicyagent.org/docs/rest-api#get-a-document-with-webhook)
does that, so point `url` at the package on `/v0/data`:

```hcl
policy_engine {
  authorizer_id = "opa"
  url           = "https://opa.example.com:8181/v0/data/hadd/authz"
  secret        = "env://PDP_SECRET"
}
```

`/v1/data` does not work: it expects `{"input": ...}` and answers under
`result`, so every request is denied.

Start OPA with TLS and make it ask for the same token. Put this next to your
policy, as `system.rego`:

```rego
package system.authz

default allow := false

allow if input.identity == opa.runtime().env.PDP_SECRET
```

```sh
opa run --server --addr :8181 \
  --tls-cert-file opa.pem --tls-private-key-file opa-key.pem \
  --authentication=token --authorization=basic \
  system.rego policy.rego
```

By default the controller does not dial loopback, private, link-local or other
special addresses. For an OPA on a loopback or private address, list it in
`allow_private_cidrs`, as in
[An authorizer on a private address](#an-authorizer-on-a-private-address);
otherwise every request is denied. Link-local and other special addresses cannot
be allowed. The certificate must chain to a root the controller's system
trusts. On Linux the `SSL_CERT_FILE` environment variable of the controller can
name a private CA.

### Policies to start from

Each of these is a complete `policy.rego` for OPA 1.0 or later. Replace the ids
and addresses with yours. A policy only narrows what grants already allow. To
apply several rules at once, put their conditions in the body of one `allow`
rule: two separate `allow` rules allow a request that passes either one.

A policy can use only the fields listed above. The controller does not send the
target's name or address, the length of the session, or whether an access
request was approved.

**Only one group may open sessions.** `group_ids` includes OIDC and LDAP managed
groups.

<!-- policy: group -->
```rego
package hadd.authz

default allow := false

allow if "g_1234567890" in input.group_ids
```

**Working hours only.** `request_time` is in UTC; the zone below does the
conversion, daylight saving included.

<!-- policy: hours -->
```rego
package hadd.authz

default allow := false

zone := "Europe/London"

workdays := {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"}

opens := 8

closes := 18

now := time.parse_rfc3339_ns(input.request_time)

allow if {
	time.weekday([now, zone]) in workdays
	hour := time.clock([now, zone])[0]
	hour >= opens
	hour < closes
}
```

**Production needs the on-call role.** `scope_ids` holds the target's project
and organization, and `role_ids` every role that applies to the user. Other
projects are not restricted.

<!-- policy: production -->
```rego
package hadd.authz

default allow := false

production := {"p_1234567890"}

on_call_role := "r_1234567890"

in_production if {
	some id in input.scope_ids
	id in production
}

allow if not in_production

allow if on_call_role in input.role_ids
```

**Only from the office or VPN.** `source_ip` is the address the controller sees;
behind a load balancer, set the listener's trusted proxies.

<!-- policy: network -->
```rego
package hadd.authz

default allow := false

allowed_networks := ["203.0.113.0/24", "2001:db8::/32"]

allow if {
	some network in allowed_networks
	net.cidr_contains(network, input.source_ip)
}
```

**Incident freeze and blocked users.** Add a project or organization id to
`frozen_scopes` to stop new sessions in it. Sessions already open are not ended;
cancel them with `hadd sessions cancel`.

<!-- policy: freeze -->
```rego
package hadd.authz

default allow := false

frozen_scopes := set()

blocked_users := {"u_1234567890"}

frozen if {
	some id in input.scope_ids
	id in frozen_scopes
}

allow if {
	not frozen
	not input.user_id in blocked_users
}
```

## Configuration reference

| Key | Type | Default | Limits | Example |
|---|---|---|---|---|
| `authorizer_id` | string | none (required) | `^[a-z0-9][a-z0-9_-]{0,63}$` | `"opa"` |
| `url` | string | none (required) | https | `"https://pdp.example.com/v1/authorize"` |
| `secret` | string | none (required) | `env://NAME` or absolute `file://`; at least 16 bytes | `"env://PDP_SECRET"` |
| `timeout` | duration | `2s` | at most `5s` | `"2s"` |
| `cache_ttl` | duration | `0s` (off) | at most `5s` | `"3s"` |
| `allow_private_cidrs` | list of CIDRs | empty | loopback or private ranges, no metadata | `["10.20.30.40/32"]` |

## Security and audit

- TLS 1.2 is the minimum; there is no `skip_verify` or TLS option, and unknown
  keys are rejected. Redirects and proxies are not followed.
- The authorizer host is dialled through the netguard dialer: loopback, private,
  link-local and metadata addresses are refused. `allow_private_cidrs` opens
  listed loopback or private ranges; link-local and metadata stay refused.
- There is no `fail_open`: every error, timeout or invalid response denies.
- Each decision writes an audit event with operation
  `authorize-session/<allow|deny>/<reason>`. The reasons are `allow`, `deny`,
  `error`, `timeout` and `invalid_response`. A request the grants refuse is not
  sent to the authorizer and writes no policy-engine event. The event fields are
  the request id, principal id, target id, authorizer id, decision, reason and
  latency.
- Request and response bodies, the URL and the secret are never logged or
  included in an event or error.

## Limits

- At most one `policy_engine` block.
- `timeout` and `cache_ttl` are rejected above 5 seconds, never clamped.
- The response body is limited to 64 KiB.
