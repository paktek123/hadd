# Install hadd with Helm

[`deploy/helm/hadd`](https://github.com/paktek123/hadd/tree/main/deploy/helm/hadd)
is a chart for one controller and one worker. If you would rather not use Helm,
use the [Kubernetes manifests](kubernetes-deploy.md).

**CI runs this chart on a kind cluster** ([`deploy-e2e`](https://github.com/paktek123/hadd/actions/workflows/deploy-e2e.yml)):
it starts the pods, initializes the database, opens a `tcp` session through the
worker, runs the upgrade steps with the same build and opens a session again.
PostgreSQL runs in the same cluster there, and the client connects through
`kubectl port-forward`. Other clusters, exposed Services, a cloud KMS and an
upgrade between releases are not covered.

You need:

- a cluster, with `kubectl` and `helm` pointed at it
- an existing PostgreSQL database that pods can reach. The chart does not include
  one.
- a TLS certificate and key for the API
- an image of hadd in a registry your cluster can pull from. None is published
  yet.

Check which cluster you are about to change:

```bash
kubectl config current-context
```

## 1. Build the image and create the secrets

Build and push the image as in
[step 1 of the manifests page](kubernetes-deploy.md#1-build-the-image). Leave the
manifests unchanged.

Then, from the repository root, create the keys and add `db-url`, `tls.crt` and
`tls.key` to `deploy/kubernetes/secrets/` as
[step 2 of that page](kubernetes-deploy.md#2-create-the-secrets) describes:

```bash
deploy/kubernetes/generate-secrets.sh
```

Load them into the namespace for the release:

```bash
cd deploy/kubernetes
kubectl create namespace hadd
kubectl -n hadd create secret generic hadd-controller-kms \
  --from-file=kms.hcl=secrets/controller-kms.hcl
kubectl -n hadd create secret generic hadd-worker-kms \
  --from-file=kms.hcl=secrets/worker-kms.hcl
kubectl -n hadd create secret generic hadd-database --from-file=url=secrets/db-url
kubectl -n hadd create secret tls hadd-tls \
  --cert=secrets/tls.crt --key=secrets/tls.key
cd ../..
```

The chart takes no secret values, only the names of these Secrets. To use other
names, set `secrets.*`.

## 2. Set the values

Write a `values.yaml` of your own:

```yaml
image:
  repository: registry.example.com/hadd
  tag: v1
worker:
  # The address clients use to reach the worker.
  publicAddress: 127.0.0.1:9202
```

`image.tag` and `worker.publicAddress` have no default, and the chart does not
render without them. It also refuses settings it does not know.
[`values.yaml`](https://github.com/paktek123/hadd/blob/main/deploy/helm/hadd/values.yaml)
lists the rest.

## 3. Initialize the database

The chart renders the database Job on its own when `databaseCommand` is set:

```bash
helm template hadd deploy/helm/hadd -f values.yaml \
  --set databaseCommand=init | kubectl -n hadd apply -f -
kubectl -n hadd wait --for=condition=complete job/hadd-db-init --timeout=5m
kubectl -n hadd logs job/hadd-db-init
```

If the wait times out, the logs say why. Note the auth method ID, the login name,
the password and the ID of the target named **Generated target with a direct
address**. Then delete the Job, which removes its log from the cluster:

```bash
kubectl -n hadd delete job/hadd-db-init configmap/hadd-db-init
```

If your cluster collects pod logs, the password is in them too. Change it after
you sign in, with `hadd accounts change-password -id <account ID>`.

## 4. Install

```bash
helm install hadd deploy/helm/hadd -n hadd -f values.yaml
kubectl -n hadd rollout status deployment/hadd-controller
kubectl -n hadd rollout status deployment/hadd-worker
```

To try it, follow
[step 4 of the manifests page](kubernetes-deploy.md#4-start-and-open-a-session)
from the port forwards on. The Service names are the same.

The names on this page are for a release called `hadd`.

## Before other people connect

Set `controller.service.type` and `worker.service.type` to expose the API and the
worker, and `worker.publicAddress` to the worker's address as clients see it.
The port workers use to reach the controller has its own `ClusterIP` Service and
stays inside the cluster. The rest of
[this list](kubernetes-deploy.md#before-other-people-connect) applies too.

## Upgrade

Back up the database, and build and push the new image. Uninstalling the release
keeps your Secrets and the database:

```bash
helm uninstall hadd -n hadd
helm template hadd deploy/helm/hadd -f values.yaml \
  --set databaseCommand=migrate | kubectl -n hadd apply -f -
kubectl -n hadd wait --for=condition=complete job/hadd-db-migrate --timeout=30m
kubectl -n hadd delete job/hadd-db-migrate configmap/hadd-db-migrate
helm install hadd deploy/helm/hadd -n hadd -f values.yaml
```

Set the new `image.tag` in `values.yaml` first. Services of type `LoadBalancer`
can get a new address when they are created again.

## Remove

```bash
helm uninstall hadd -n hadd
kubectl delete namespace hadd
```

The database is not touched.
