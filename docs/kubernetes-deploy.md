# Run hadd on Kubernetes

[`deploy/kubernetes/`](https://github.com/paktek123/hadd/tree/main/deploy/kubernetes)
holds plain YAML manifests for one controller and one worker. This page is about
running hadd itself in a cluster. To reach a cluster's API through hadd, see
[Kubernetes targets](kubernetes-targets.md).

**CI runs these manifests on a kind cluster** ([`deploy-e2e`](https://github.com/paktek123/hadd/actions/workflows/deploy-e2e.yml)):
it starts the pods, initializes the database, opens a `tcp` session through the
worker, runs the upgrade steps with the same build and opens a session again.
PostgreSQL runs in the same cluster there, and the client connects through
`kubectl port-forward`. Other clusters, exposed Services, a cloud KMS and an
upgrade between releases are not covered.

You need:

- a cluster, and `kubectl` pointed at it
- an existing PostgreSQL database that pods can reach. The manifests do not
  include one.
- a TLS certificate and key for the API
- Docker, the Go version in `.go-version`, and `openssl`

Check which cluster you are about to change:

```bash
kubectl config current-context
```

## 1. Build the image

No hadd image is published yet. From the repository root, build one for your
nodes' architecture (`amd64` or `arm64`) and push it to a registry your cluster
can pull from:

```bash
GOOS=linux GOARCH=amd64 make build-no-ui
docker build --platform linux/amd64 --target dev -t registry.example.com/hadd:v1 .
docker push registry.example.com/hadd:v1
```

Set that name in the manifests:

```bash
cd deploy/kubernetes
sed -i.bak 's#localhost/hadd:local#registry.example.com/hadd:v1#' \
  controller.yaml worker.yaml db-init.yaml db-migrate.yaml
rm ./*.bak
```

The other commands on this page run in `deploy/kubernetes`.

`make build-no-ui` leaves out the web UI. To include it, use `make build`, which
needs a Node toolchain.

## 2. Create the secrets

```bash
./generate-secrets.sh
```

This writes new `root` and `worker-auth` keys to `deploy/kubernetes/secrets/`,
which Git ignores. **Back up `controller-kms.hcl`.** Without its `root` key the
database cannot be read.

Add three files to `secrets/`:

- `db-url`: the database URL, such as
  `postgresql://USER:PASSWORD@HOST:5432/hadd?sslmode=verify-full`. Write it with
  an editor, so the password stays out of your shell history. If a private
  certificate authority signed the database's certificate, you also have to mount
  that certificate and name it with `sslrootcert`.
- `tls.crt` and `tls.key`: the certificate and key for the API. To try hadd
  through `kubectl port-forward`, a self-signed certificate for this machine is
  enough:

  ```bash
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout secrets/tls.key -out secrets/tls.crt
  ```

Then load them into the cluster:

```bash
kubectl apply -f namespace.yaml
kubectl -n hadd create secret generic hadd-controller-kms \
  --from-file=kms.hcl=secrets/controller-kms.hcl
kubectl -n hadd create secret generic hadd-worker-kms \
  --from-file=kms.hcl=secrets/worker-kms.hcl
kubectl -n hadd create secret generic hadd-database --from-file=url=secrets/db-url
kubectl -n hadd create secret tls hadd-tls \
  --cert=secrets/tls.crt --key=secrets/tls.key
kubectl -n hadd create configmap hadd-worker-address \
  --from-literal=public-addr=127.0.0.1:9202
```

`public-addr` is the address clients use to reach the worker. `127.0.0.1:9202`
suits the port forward in step 4.

No manifest holds a secret or a default for one. A pod does not start until the
Secrets and ConfigMaps it names exist.

## 3. Initialize the database

```bash
kubectl apply -f config.yaml -f db-init.yaml
kubectl -n hadd wait --for=condition=complete job/hadd-db-init --timeout=5m
kubectl -n hadd logs job/hadd-db-init
```

If the wait times out, the logs say why. Note the auth method ID, the login name, the password and the ID of the target
named **Generated target with a direct address**. Then delete the Job, which
removes its log from the cluster:

```bash
kubectl -n hadd delete job hadd-db-init
```

If your cluster collects pod logs, the password is in them too. Change it after
you sign in, with `hadd accounts change-password -id <account ID>`.

Do not run `kubectl apply -f .` in this directory. It would also start the
database Jobs.

## 4. Start and open a session

```bash
kubectl apply -f controller.yaml -f worker.yaml
kubectl -n hadd rollout status deployment/hadd-controller
kubectl -n hadd rollout status deployment/hadd-worker
```

Forward the API and the worker to your machine, each in its own terminal:

```bash
kubectl -n hadd port-forward service/hadd-controller 9200:9200
kubectl -n hadd port-forward service/hadd-worker 9202:9202
```

Use a `hadd` binary built for your own machine:

```bash
export HADD_ADDR=https://127.0.0.1:9200
export HADD_CACERT="$PWD/secrets/tls.crt"
hadd authenticate password -auth-method-id <auth method ID> -login-name admin
hadd targets update tcp -id <target ID> -address hadd-controller -default-port 9200
hadd connect -target-id <target ID> -listen-port 8080
```

While `connect` runs, this request goes through the worker to the controller's
API. Any HTTP response shows that the session works:

```bash
curl --cacert secrets/tls.crt -I https://127.0.0.1:8080/
```

## Before other people connect

- Use a certificate for the name clients use.
- Expose the `hadd-controller` port `9200` and the `hadd-worker` port `9202`, for
  example by changing the Service type to `LoadBalancer`. Do not expose the
  controller's port `9201` unless workers run outside the cluster.
- Set `public-addr` in `hadd-worker-address` to the worker's address as clients
  see it, and restart the worker.
- Consider a cloud KMS in place of the `aead` keys.
- Limit who can read Secrets in the `hadd` namespace, and turn on encryption of
  Secrets at rest.
- Back up the database.

No `recovery` KMS key is configured, so nothing but a sign-in can administer the
installation.

## Upgrade

Back up the database. Build and push the new image, and set its name in the
manifests. Then:

```bash
kubectl -n hadd scale deployment/hadd-controller deployment/hadd-worker --replicas=0
kubectl apply -f config.yaml -f db-migrate.yaml
kubectl -n hadd wait --for=condition=complete job/hadd-db-migrate --timeout=30m
kubectl -n hadd delete job hadd-db-migrate
kubectl apply -f controller.yaml -f worker.yaml
```

## Remove

```bash
kubectl delete namespace hadd
```

The database is not touched.
