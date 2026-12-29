# Kubernetes host catalogs

The `kubernetes` host plugin keeps the hosts of a host catalog in step with the
Services or Pods of a cluster. Host sets select them by label selector.

## Business case

Cluster addresses change whenever a workload is redeployed. A list of hosts that
somebody types in goes stale, and an old address can be handed to a different
workload while a target still points at it. With a host catalog the cluster is
the source of the list: a team labels a workload once, and access to it follows.

The plugin only lists. It never creates, changes or deletes anything in the
cluster.

## Set up the cluster

Give a service account permission to list, and nothing else. Leave out the
resource you do not need:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: hadd-discovery
  namespace: kube-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: hadd-discovery
rules:
  - apiGroups: [""]
    resources: ["services", "pods"]
    verbs: ["list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: hadd-discovery
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: hadd-discovery
subjects:
  - kind: ServiceAccount
    name: hadd-discovery
    namespace: kube-system
---
apiVersion: v1
kind: Secret
metadata:
  name: hadd-discovery-token
  namespace: kube-system
  annotations:
    kubernetes.io/service-account.name: hadd-discovery
type: kubernetes.io/service-account-token
```

To limit discovery to one namespace, use a `Role` and `RoleBinding` there and
set `namespace` on each host set.

Save the token and the cluster CA:

```sh
kubectl -n kube-system get secret hadd-discovery-token -o jsonpath='{.data.token}' | base64 -d > token
kubectl -n kube-system get secret hadd-discovery-token -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
```

A token made with `kubectl create token` also works, but it expires, and the
catalog stops syncing when it does.

## Create a catalog

```sh
hadd host-catalogs create plugin -scope-id p_1234567890 -plugin-name kubernetes \
  -name prod-cluster \
  -string-attr api_server=https://k8s.example.com:6443 \
  -string-attr ca_certificate=file://ca.crt \
  -string-secret token=file://token
```

| Value | Kind | Meaning |
|---|---|---|
| `api_server` | attribute, required | `https` URL of the API server. |
| `ca_certificate` | attribute, required | PEM certificate that signed the API server certificate. System roots are not used. |
| `token` | secret, required | Service account token. Stored encrypted and never shown. |

### Private API servers

Private addresses are refused by default. Only the operator can allow them, by
naming the ranges in the controller configuration and restarting the
controller:

```hcl
controller {
  name = "controller-1"
  # ...
  kubernetes_discovery_allowed_cidrs = ["10.20.0.0/16"]
}
```

The ranges apply to the `kubernetes` catalogs of every project, so keep them as
narrow as the API servers need. Set the same value on every controller: any of
them can run a sync.

Only ranges inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and
`fc00::/7` are accepted, and none that holds a cloud metadata address. The
controller does not start with any other value. Loopback and link-local
addresses can never be allowed. The address is checked each time the controller
connects, so a host name that starts to resolve elsewhere is refused.

A catalog has no setting for this: `allowed_cidrs` as a catalog attribute is
rejected.

Rotate the token with:

```sh
hadd host-catalogs update plugin -id hcplg_1234567890 -string-secret token=file://token
```

Changing `api_server` or `ca_certificate` needs the token again in the same
command, so that a stored token is never sent somewhere it was not entered for.

## Create host sets

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name web \
  -string-attr label_selector=app=web
```

| Attribute | Meaning |
|---|---|
| `label_selector` | Required. A [Kubernetes label selector](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors). |
| `resource` | `services` (default) or `pods`. |
| `namespace` | One namespace. Without it every namespace is listed. |

A Service gives its cluster IPs, load balancer addresses or, for an
`ExternalName` Service, that name. A headless Service without any of these is
left out. A Pod is listed only while it is running, ready and not being deleted,
with its Pod IPs.

A host's external id is `services/<namespace>/<name>` or
`pods/<namespace>/<name>`.

Cluster IPs and Pod IPs are usually reachable only from inside the cluster
network, so the worker that proxies the session must be in that network.

## Who chooses the hosts

The cluster does. Anyone who can create a Service or a Pod that matches a set's
selector, in a namespace the set lists, adds a host to it. An `ExternalName`
Service can point anywhere, inside or outside the cluster. A session to such a
host reaches it with whatever credentials the target sends.

Set `namespace` on every host set, to a namespace where only people you trust
with the target can create Services and Pods. Without it, every namespace counts.

## How often hosts are synced

A new or changed host set is synced at once. After that a set is synced every 10
minutes, so a change in the cluster can take that long to reach hadd. Until then
a session can be sent to an address a deleted Pod or Service had, which the
cluster may have given to something else. Set a shorter interval on the set
where that matters:

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name web \
  -string-attr label_selector=app=web -sync-interval 1m
```

`-sync-interval` also works on `hadd host-sets update plugin`.

## When a sync fails

If the API server cannot be reached, refuses the token or returns a listing that
cannot be read in full, nothing changes: the hosts of the last good sync stay.
Removing the service account therefore does not remove hosts. Delete the catalog
to remove them. The controller log records the failed sync.

## Limits

- A listing is at most 10,000 objects, in pages of at most 8 MiB.
- All the listings of one catalog sync have one minute together.
- kubeconfig files and client certificates are not accepted.
- The web UI has forms for the catalog and its host sets. It has no field for the
  private ranges, which only the operator sets.
