# Kubernetes targets

A `kubernetes` target gives people and jobs `kubectl` access to a Kubernetes
API server through a hadd worker. The session is authorized, time limited and
revocable like any other, and `hadd connect kube` sets `kubectl` up for it.

## Why use it

Cluster access usually means long-lived kubeconfig files on laptops and CI
runners, and an API server reachable from wherever those are. With a
kubernetes target the API server only has to be reachable from a worker, who
may connect is decided by hadd roles, and the kubeconfig is written for one
session and removed when `hadd connect kube` exits. The CA certificate and
server name are stored on the target, so users cannot get them wrong.

## Use cases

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

Only brokered credentials are accepted: exactly one per session, either a
`json` credential or a `vault-generic` library with no credential type. These
shapes work:

| Secret | Used as |
| --- | --- |
| `token` or `service_account_token` | bearer token |
| `client-certificate-data` and `client-key-data` (base64 PEM) | client certificate |
| `kubeconfig`, or a kubeconfig object | the token or certificate of its current context |

A brokered kubeconfig may not use exec plugins or auth providers, or turn off
TLS verification. The target's CA certificate and server name always win.

## Security

* **The credential reaches the client.** It is brokered, so the user can read
  it and, if they can reach the API server some other way, use it outside hadd
  until it expires. Use short-lived, narrowly scoped tokens, and keep the API
  server unreachable except from workers.
* **TLS is end to end** between `kubectl` and the API server. The worker
  relays bytes and cannot read requests, responses or tokens.
* **Kubernetes RBAC still applies.** hadd decides who may open a session; the
  token decides what they can do in the cluster.
* Connections fail when the target has no CA certificate or server name, or
  the certificate does not match. There is no insecure fallback.

## Limits

* hadd records that a session and its connections happened, not the API
  requests made in them. Use the cluster's audit log for that.
* Sessions of this target type are not recorded.
  [A design for request audit and recording](rfc/kubernetes-recording.md) is
  proposed, not built.
* Cancelling a session closes its connections but does not revoke a token that
  the client has copied.
