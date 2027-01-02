# RFC: Kubernetes session recording and request audit

Status: Approved for building (owner decision, 2026-12-31): the recommendation
of each of the [decisions](#decisions), and recording is optional.
Tracking: epic #1350; issues #1394 to #1399

## What exists today

- A `kubernetes` session is a byte relay
  (`internal/daemon/worker/proxy/kube`). TLS is end to end between `kubectl`
  and the API server, so the worker sees neither requests nor credentials.
- Only brokered credentials are accepted, so the user holds the cluster
  credential. See [the target design](kubernetes-target.md).
- `enable_session_recording` is refused on `kubernetes` targets.
- hadd records that a session and its connections happened, and nothing about
  the API requests in them.

## Summary

A `kubernetes` target with an injected credential gets a different worker
handler. The worker ends the client's TLS, reads each API request, and opens
its own verified TLS connection to the API server with the credential, which
the user never receives. Every such session is audited request by request. A
target can also require that the terminal streams of `kubectl exec` and
`attach` are recorded.

A target without an injected credential keeps today's relay, unchanged.

## Recording is optional

Recording is off unless `enable_session_recording` is set on the target. It can
always be turned off, and a target with it off needs no storage bucket, scratch
directory or `bsr` key. Request audit of injected sessions is separate and has
no setting (decision 1).

## Implementation status

Step 1, credential injection, is built for bearer tokens. Client certificates
cannot be injected yet. Step 2, request audit, is built for injected
sessions. They are not recorded yet, and `enable_session_recording` is still
refused on `kubernetes` targets.

## Ending TLS at the worker

The client's traffic already reaches the worker inside the session's own TLS
connection. Inside that, `kubectl` speaks TLS a second time, to the worker:

- **Server certificate.** The worker presents the session certificate, which
  it already holds. It is made for each session, expires with it, and names the
  session id. `hadd connect kube` writes it into the kubeconfig as the only
  trusted CA and sets `tls-server-name` to the session id. Verification is
  never turned off.
- **Client certificate.** The worker requires the same session certificate and
  key from `kubectl`, and `connect kube` writes both into the kubeconfig
  (mode `0600`, removed on exit). Without this, any local user or web page that
  reached the local listener would act with the injected credential.

Both are known to the client when the session is authorized, so this needs no
new handshake field. The inner connection offers HTTP/1.1 only.

To the API server, the worker verifies with the CA certificate and server name
stored on the target, as `connect kube` does today. It does not follow
redirects and has no option to skip verification.

## Credential injection

- The target takes one `injected_application` source: a static `json`
  credential or a Vault generic library, holding a bearer token (`token` or
  `service_account_token`) or a client certificate and key. Kubeconfigs, exec
  plugins and auth providers are refused.
- The controller resolves it when the session is authorized and sends it to
  the assigned worker inside the session input, encrypted, as for `ssh` and
  `http`. It is held in memory and never returned to the client, logged or put
  in an event.
- The new session input is its own message. A worker that does not know it
  refuses the session. It must not fall back to the relay, which would send the
  user's requests to the API server unrecorded and without a credential.
- A missing, unreadable or unsupported credential refuses the session.

Before forwarding, the worker removes the client's `Authorization`, `Cookie`,
`X-Remote-*` and hop-by-hop headers, and any credential carried in
`Sec-WebSocket-Protocol`. It refuses a request with an `Impersonate-*` header,
which would let the user choose who the injected credential acts as.

## Request audit

Every session with an injected credential is audited. There is no setting.

Each audit event holds the session id, connection id, request id, verb, API
group and version, resource, subresource, namespace, object name, response
status and byte counts. The user is that of the session. For a path that is not
a resource, such as `/version`, only the first segment is kept.

The worker derives the verb and resource from the method and path the way the
API server does. A request it cannot classify, or whose path is not in
canonical form (dot segments, encoded slashes, empty segments), is refused, so
that a request cannot be audited as one thing and served as another.

For a request that changes something, and for every upgraded stream, the worker
writes an event **before** forwarding and another with the result. A read is
audited once, before its response is passed on. A session is refused when audit
events are disabled.

### What is not recorded

No header, request body, response body or query value goes into an audit event
or a recording of requests. Secret values therefore never reach either.

The command of `exec` is not in audit events, since a command line can hold a
password or token. It is in the recording, when the target records.

If bodies are wanted later (decision 9), they need redaction first: `data` and
`stringData` of Secrets, the annotation that keeps the last applied object,
whole patch documents sent to Secrets, the tokens in `TokenRequest` and
`TokenReview`, and any body in an encoding the worker cannot parse.

## Terminal recording

It is turned on with the existing `enable_session_recording` and
`storage_bucket_id` attributes, on a target with an injected credential.

- The worker accepts `exec` and `attach` over WebSocket only, with the
  `v4.channel.k8s.io` or `v5.channel.k8s.io` subprotocol. It reads the stream
  numbers (input, output, error, status, resize) and records each. It removes
  `Sec-WebSocket-Extensions`, so that frames are not compressed. A frame it
  cannot read ends the session.
- `kubectl` uses WebSockets for `exec` and `attach` by default from 1.31. SPDY
  and every other upgrade are refused on a recording target (decision 4).
- Storage is the BSR format, scratch directory, upload, `bsr` key and storage
  bucket of [SSH recording](ssh-session-recording.md), with a new protocol
  identifier. Channel data is encrypted as `ssh` recordings are. The command
  and the container are channel requests, so they are encrypted too.
- `kubectl` opens several connections in one session. One recording holds them
  all: a BSR connection for each, and a channel for each `exec` or `attach`
  stream. `ssh` recording allows one connection, so this needs new code.
- A download turns the output and resize streams of a terminal into an
  asciicast, and checks signatures first.
- What the user types is recorded without masking. Masking of output is
  decision 11.

## Other streams

On a target that records:

| Stream | Behaviour | Reason |
| --- | --- | --- |
| `exec`, `attach` | Recorded | The point of recording. |
| `cp` | Recorded, as the `exec` it is | It is `tar` run through `exec`. The worker cannot tell it from any other command, so refusing it would not be reliable. The file is in the recording, and counts against the scratch quota. |
| `port-forward` | Refused | Arbitrary TCP that no recording can describe, and a way to reach a pod's shell or database around the recording. |
| `proxy` on pods, services and nodes | Refused, upgrades included | It reaches things behind the API server. `nodes/proxy` can run commands through the kubelet. |
| Other upgrades | Refused | Unknown streams are not allowed through unrecorded. |
| `logs -f`, watches | Allowed, audited, response not recorded | They are reads. |

On a target that injects but does not record, `port-forward`, `proxy` and SPDY
upgrades are relayed, and audited with their byte counts.

On every injected target, creating a `serviceaccounts/token` or a
`certificatesigningrequests` object is refused: each can hand the user a
cluster credential of their own (decision 8). So is creating a Secret of type
`kubernetes.io/service-account-token`, which the cluster fills with a
long-lived token for the service account named on it, for the user to read
afterwards. To tell, the worker reads the body of every request that can create
a Secret, server-side apply patches included, without storing it. A body it
cannot parse is refused.

## Fail closed

- A session that must be recorded is refused when its worker has no scratch
  directory, `bsr` key or access to the bucket, or does not support recording.
- When a record cannot be written, whether an audit event or a recording chunk,
  the whole session ends: every connection is closed and no further request is
  forwarded. Nothing is forwarded before its first audit event is written.
- A full scratch directory ends the session. An upload that fails is retried
  and stays reported as pending, as for `ssh`.
- Expiry and cancel close every connection, upgraded ones included.

## Failure modes

| Failure | Behaviour |
| --- | --- |
| Credential cannot be resolved | Session creation fails. |
| Worker does not support injection | The session is refused, never relayed. |
| Older `hadd connect kube` | Fails: it has no certificate to present. |
| API server certificate does not match | The request fails. No downgrade. |
| API server rejects the credential | Its 401 or 403 is passed on and audited. |
| Audit events disabled | Session refused. |
| Audit or recording write fails | Session ended. |
| Unclassifiable request or unknown upgrade | Refused and audited. |

## Limits the documentation must state

- Only traffic through this target is seen. Somebody with their own credential
  and network access, or another target to the same API server, is not.
- A user who may create workloads can start one that acts in the cluster. The
  audit shows that it was created, not what it did.
- What a user does from a pod's shell is in the recording as terminal text, not
  as audited requests.
- Kubernetes RBAC on the injected credential still decides what is possible.

## Suggested implementation order

Each is one pull request. No setting is accepted before the worker enforces it.

1. **Credential injection.** The worker handler, header rules and refused
   resources; the session input; then the API accepts an injected source on
   `kubernetes` targets, and `hadd connect kube` uses the session certificate.
   Documented as not yet audited.
2. **Request audit**, for every injected session.
3. **`exec` and `attach` recording** in the worker, with the stream rules.
   `enable_session_recording` stays refused.
4. **Upload, registration and the target setting.** The API accepts
   `enable_session_recording` once a worker records and uploads.
5. **Playback and download** in the API and CLI.
6. **Web UI and documentation.**

## Decisions

The owner accepted every recommendation below on 2026-12-31.

1. **Are injection and audit one switch?** Recommendation: yes. A target with
   an injected source is terminated and audited; one without keeps the relay.
2. **Is the session certificate right for the inner TLS?** Recommendation:
   yes. It already exists on both sides and expires with the session. A second
   key pair per session would need new fields and protects little more.
3. **May an injected target also broker credentials?** Recommendation: no. A
   brokered cluster credential lets the user go around the worker.
4. **May recording targets require a `kubectl` that uses WebSockets (1.31 or
   later)?** Recommendation: yes. Supporting SPDY as well means a second stream
   parser for clients that are being retired.
5. **Record `cp`, or refuse every `exec` that sends input without a terminal?**
   Recommendation: record. Refusing would also stop ordinary pipes into a pod,
   and `tar` over a terminal would still move files.
6. **`port-forward` on a recording target?** Recommendation: refuse.
7. **`proxy` subresources on a recording target?** Recommendation: refuse.
8. **Refuse requests that mint credentials on injected targets?** That is
   `serviceaccounts/token`, `certificatesigningrequests`, and creating a Secret
   of type `kubernetes.io/service-account-token`: a user who may create Secrets
   gets a long-lived token that way, even where `serviceaccounts/token` is
   refused. Recommendation: yes, all three. Reading Secrets that already exist,
   which can also hold credentials, is left to the role of the injected
   credential, and the documentation says so.
9. **Record request and response bodies?** Recommendation: not in this epic.
   Without bodies nothing needs redacting, and nothing can be redacted wrongly.
   The cost is that the audit says which object changed, not how.
10. **Two audit events for changes and streams?** Recommendation: yes. One event
    written afterwards can be lost after the change has happened.
11. **Mask terminal output?** Recommendation: as `ssh` does, with the built-in
    detectors, on streams with a terminal. Streams without one (`cp`, pipes)
    reach the user unchanged, because masking would corrupt files, and are
    recorded unchanged, encrypted.
