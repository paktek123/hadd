# Kubernetes targets

A `kubernetes` target gives people and jobs `kubectl` access to a Kubernetes
API server through a hadd worker. The session is authorized, time limited and
revocable like any other, and `hadd connect kube` sets `kubectl` up for it.

## Business case

Platform teams, who run the clusters, and security teams, who answer for who can reach them, are the ones who gain. Cluster access usually means long-lived kubeconfig files on laptops and CI
runners, and an API server reachable from wherever those are. With a
kubernetes target the API server only has to be reachable from a worker, who
may connect is decided by hadd roles, and the kubeconfig is written for one
session and removed when `hadd connect kube` exits. The CA certificate and
server name are stored on the target, so users cannot get them wrong. With an
injected credential nobody has a cluster token or key to leak, copy or hand
back when they leave. Without this, removing someone's access means finding and
rotating every credential they were given.

## What an organisation uses it for

1. **A private API server.** Keep the API server off the public network and
   let a worker inside the network reach it.
2. **On-call access.** Grant `authorize-session` on a production cluster to
   the on-call group, and cancel a session when the incident is over.
3. **Short-lived tokens from Vault.** Broker a token from Vault's Kubernetes
   secrets engine, so no static credential is handed out.
4. **CI deployments.** Let a pipeline authenticate to hadd and run
   `kubectl apply` without keeping a kubeconfig in its secrets.
5. **Contractor access.** Give time-limited access to one namespace with a
   token bound to a narrow Kubernetes role.
6. **Many clusters, one workflow.** Users run the same command for every
   cluster and only change the target.

Security and compliance teams get one place that decides and records who may
reach a cluster; platform teams stop handing out kubeconfig files; auditors can
read, for sessions with an injected credential, which objects each user read or
changed. It supports access control and activity logging controls; it does not
by itself make an organisation compliant with any framework.

## Set up a target

You need `kubectl` on the client, the API server's CA certificate in PEM
form, and a name the API server certificate is valid for.

```bash
hadd targets create kubernetes \
  -scope-id p_1234567890 \
  -name prod-cluster \
  -address 10.0.4.10 \
  -kube-ca-certificate file://cluster-ca.pem \
  -kube-tls-server-name api.prod.example.internal
```

Use host sources instead of `-address` if the cluster's addresses are kept in
a host catalog.

Then give the target one credential. With a static store, put the token in a
file readable only by you, for example `{"token": "..."}`:

```bash
hadd credential-stores create static -scope-id p_1234567890
hadd credentials create json \
  -credential-store-id csst_1234567890 \
  -object file://kube-token.json
hadd targets add-credential-sources \
  -id <target-id> \
  -brokered-credential-source <credential-id>
```

With Vault's Kubernetes secrets engine, use a generic credential library on a
Vault credential store:

```bash
hadd credential-libraries create vault-generic \
  -credential-store-id csvlt_1234567890 \
  -vault-path kubernetes/creds/deployer \
  -vault-http-method post \
  -vault-http-request-body '{"kubernetes_namespace": "apps"}'
hadd targets add-credential-sources \
  -id <target-id> \
  -brokered-credential-source <library-id>
```

Do not set `-credential-type` on this library. `connect kube` reads the reply of
a `vault-generic` library on a `kubernetes` target as it is.

## Inject the credential

With an injected credential the user never receives the cluster credential. The
worker ends `kubectl`'s TLS and opens its own connection to the API server,
which it verifies with the CA certificate and server name of the target. It
adds the token to each request, or presents the client certificate on that
connection.

Every request of such a session is audited (see [Audit events](#audit-events)).

The target takes one injected source, and no brokered source next to it. For a
bearer token use a `json` credential with a `token` string, or a Vault generic
credential library with the `bearer_token` credential type:

```bash
hadd credential-libraries create vault-generic \
  -credential-store-id csvlt_1234567890 \
  -vault-path kubernetes/creds/deployer \
  -vault-http-method post \
  -vault-http-request-body '{"kubernetes_namespace": "apps"}' \
  -credential-type bearer_token \
  -credential-mapping-override token_attribute=service_account_token

hadd targets add-credential-sources \
  -id <target-id> \
  -injected-application-credential-source <credential or library id>
```

### Inject a client certificate

For a client certificate, use a `json` credential, or a Vault generic library
without a credential type, whose secret has `client-certificate-data` and
`client-key-data` at the top level. Both are base64 encoded PEM, as in a
kubeconfig, so the values can be copied from one. `kube-cert.json`:

```json
{
  "client-certificate-data": "<base64 of client.crt>",
  "client-key-data": "<base64 of client.key>"
}
```

```bash
hadd credentials create json \
  -credential-store-id csst_1234567890 \
  -object file://kube-cert.json
hadd targets add-credential-sources \
  -id <target-id> \
  -injected-application-credential-source <credential id>
```

From Vault, for a secret in a KV version 1 mount that has those two keys:

```bash
hadd credential-libraries create vault-generic \
  -credential-store-id csvlt_1234567890 \
  -vault-path kv/clusters/prod
```

Authorizing a session fails when the secret has only one of the two keys, also
has a `token`, is not base64 PEM, or the certificate and key do not match:

| Reason in the error |
| --- |
| `the credential holds both a token and a client certificate` |
| `the credential needs both client-certificate-data and client-key-data` |
| `client-certificate-data and client-key-data must be base64 encoded PEM` |
| `client-certificate-data must not hold a private key` |
| `the client certificate and key do not parse or do not match` |

A KV version 2 reply nests the keys under `data`, which is not read.

Upgrade the controllers, the workers
and `hadd` on the users' machines before you turn injection on: a worker without
support refuses the session, and an older `hadd connect kube` cannot use it.

`hadd connect kube` then writes a kubeconfig that trusts the certificate of the
session, and presents it to the worker. It holds no cluster credential.

The worker refuses these requests of an injected session:

- any with an `Impersonate-` header;
- creating a `serviceaccounts/token` or a certificate signing request;
- writing a Secret of type `kubernetes.io/service-account-token` or
  `bootstrap.kubernetes.io/token`, or one that names a service account in the
  `kubernetes.io/service-account.name` annotation. Editing such a Secret through
  the target is refused too, and so is a Secret write whose body is not JSON or
  protobuf;
- an upgrade other than WebSocket or SPDY, and a path that is not in canonical
  form.

It removes the client's own `Authorization`, `Cookie` and `X-Remote-` headers.

## Audit events

Every request of a session with an injected credential is written as an audit
event with the operation `kubernetes-request`. There is no setting to turn this
off. Sessions with a brokered credential are relayed as encrypted bytes and
their requests are not audited.

A request that changes something (`POST`, `PUT`, `PATCH`, `DELETE`) and every
upgraded stream (`exec`, `attach`, `port-forward`) gets two events with the
same `request_id`: one with `stage` `request`, written before the request is
forwarded, and one with `stage` `response`, written with the result. A read gets
one `response` event, written before the response is passed on. A request the
worker refuses gets one `response` event with status 403.

For `kubectl get secret db -n prod` the `details` of the event are:

```json
{"session_id":"s_1234567890","connection_id":"sc_1234567890",
 "request_id":"e_1234567890","stage":"response","verb":"get",
 "api_version":"v1","resource":"secrets","namespace":"prod","name":"db",
 "status":200,"response_bytes":1893}
```

| Field | Content |
| --- | --- |
| `session_id`, `connection_id` | The session and connection. The user is that of the session. |
| `request_id` | The same in both events of one request. |
| `stage` | `request` or `response`. |
| `verb` | `get`, `list`, `watch`, `create`, `update`, `patch`, `delete` or `deletecollection`; for a path that is not a resource, the method in lower case. |
| `api_group`, `api_version`, `resource`, `subresource`, `namespace`, `name` | From the request path. `name` is empty for a create and for a list. |
| `path_prefix` | Instead of the resource for other paths: `/` and the first segment, for example `/version`. |
| `status` | HTTP status. Not present in a `request` event. |
| `request_bytes`, `response_bytes` | Body or stream bytes. In a `request` event and a read they are the declared length, `-1` when unknown. A zero is left out. |

Headers, bodies, query values and `exec` command lines are never in an event.

Events go to the worker's event sinks, so the worker needs audit events enabled:

```hcl
events {
  audit_enabled = true
  sink "stderr" {
    name        = "all-events"
    event_types = ["*"]
    format      = "cloudevents-json"
  }
}
```

With `audit_enabled = false` the worker refuses every session with an injected
credential (`audit events are disabled, and injected sessions need them`). When
an event cannot be written, the worker closes every connection of the session
and serves no further connection of it. Start a new session once the sink works.

## Connect

```bash
hadd connect kube -target-id <target-id> -- get pods
hadd connect kube -target-id <target-id> -namespace apps -- logs deploy/web -f
hadd connect kube -target-id <target-id> -- exec -it web-0 -- sh
```

The command authorizes a session, listens on a local port, writes a
`kubeconfig` with mode `0600` in a private temporary directory, runs `kubectl`
with `KUBECONFIG` pointing at it, and removes it on exit.

## Reference

Target settings:

| Flag | Attribute | Meaning |
| --- | --- | --- |
| `-kube-ca-certificate` | `ca_certificate` | PEM CA of the API server; `file://` and `env://` work. Required to connect. |
| `-kube-tls-server-name` | `tls_server_name` | DNS name the server certificate is verified against. Required to connect. |
| `-address` | `address` | Address of the API server, or use host sources. |
| `-default-port` | `default_port` | API server port, 443 if unset. |

Connect flags: `-namespace` sets the default namespace of the generated
kubeconfig, and arguments after `--` go to `kubectl`. `-host` cannot replace
the server name stored on the target.

A brokered session takes exactly one credential, either a `json` credential or
a `vault-generic` library with no credential type. These shapes work:

| Secret | Used as |
| --- | --- |
| `token` or `service_account_token` | bearer token |
| `client-certificate-data` and `client-key-data` (base64 PEM) | client certificate |
| `kubeconfig`, or a kubeconfig object | the token or certificate of its current context |

A brokered kubeconfig may not use exec plugins or auth providers, or turn off
TLS verification. The target's CA certificate and server name always win.

## Security and audit

* **A brokered credential reaches the client.** It is brokered, so the user can read
  it and, if they can reach the API server some other way, use it outside hadd
  until it expires. Use short-lived, narrowly scoped tokens, and keep the API
  server unreachable except from workers.
* **With a brokered credential TLS is end to end** between `kubectl` and the API
  server. The worker relays bytes and cannot read requests, responses or
  tokens. With an injected credential it reads them all.
* **Kubernetes RBAC still applies.** hadd decides who may open a session; the
  token decides what they can do in the cluster.
* Connections fail when the target has no CA certificate or server name, or
  the certificate does not match. There is no insecure fallback.

## Limits

* A read reaches the API server before its audit event is written. The event is
  written before the response is passed on.
* The byte count of a read is the declared `Content-Length`, or `-1` if it is
  unknown.
* Requests are audited only for sessions with an injected credential. For a
  brokered credential, use the cluster's audit log.
* A create has no object name in its event.
* Only traffic through this target is seen. Somebody with their own credential
  and network access is not.
* Sessions of this target type are not recorded.
* Cancelling a session closes its connections but does not revoke a token that
  the client has copied.
