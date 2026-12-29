# Run hadd with Docker Compose

[`deploy/compose/`](https://github.com/paktek123/hadd/tree/main/deploy/compose)
starts a controller, a worker and PostgreSQL on one host. It is a starting point
for a small or trial installation. It has one copy of each service and no
backups.

**The image build and the Compose file have not yet been run with Docker.** The
configuration files were tried with `hadd` run directly against PostgreSQL.

hadd does not publish a container image that this file uses, so you build the
image from your checkout.

You need Docker with Compose v2, the Go version in `.go-version`, and `openssl`.

## 1. Build the image

From the repository root, build a Linux binary for your Docker engine and put it
in an image:

```bash
GOOS=linux GOARCH=$(docker version --format '{{.Server.Arch}}') make build-no-ui
cd deploy/compose
echo 'HADD_WORKER_PUBLIC_ADDR=127.0.0.1:9202' > .env
docker compose build
```

`HADD_WORKER_PUBLIC_ADDR` is the address clients use to reach the worker. Compose
reads it from `.env` and refuses to run without it. The other commands on this
page run in `deploy/compose`.

`make build-no-ui` leaves out the web UI. To include it, use `make build`, which
needs a Node toolchain.

## 2. Create the secrets

```bash
./generate-secrets.sh
```

This writes new random values to `deploy/compose/secrets/`, which Git ignores:

| File | Contents |
|---|---|
| `db-password`, `db-url` | The PostgreSQL password |
| `controller-kms.hcl` | The `root` and `worker-auth` keys |
| `worker-kms.hcl` | The `worker-auth` key |
| `tls.crt`, `tls.key` | A self-signed certificate for `localhost` and `127.0.0.1` |

**Back up `controller-kms.hcl`.** Without its `root` key the database cannot be
read. The files are readable by the containers' users, and the directory's mode
keeps other users on the host out. Do not loosen the directory's mode.

The script does nothing if `secrets/` already exists.

## 3. Initialize the database

```bash
docker compose run --rm db-init
```

The output includes an auth method ID, a login name, a password and two targets.
Step 5 needs the ID of the one named **Generated target with a direct address**.
The password is shown only this once.

## 4. Start and sign in

```bash
docker compose up -d
```

Use a `hadd` binary built for your own machine. On Linux, the one from step 1
works. On macOS, run `make build-no-ui` again from the repository root.

```bash
export HADD_ADDR=https://127.0.0.1:9200
export HADD_CACERT="$PWD/secrets/tls.crt"
../../bin/hadd authenticate password -auth-method-id <auth method ID> -login-name admin
```

## 5. Open a session

Point the target named **Generated target with a direct address** at the
controller's own API, which the worker can reach, and connect to it. The other
target uses host sources, so `-address` does not work on it.

```bash
../../bin/hadd targets update tcp -id <target ID> -address controller -default-port 9200
../../bin/hadd connect -target-id <target ID> -listen-port 8080
```

While `connect` runs, this request goes through the worker, in a second terminal
in `deploy/compose`:

```bash
curl --cacert secrets/tls.crt -I https://127.0.0.1:8080/
```

## Before other machines connect

The defaults listen on `127.0.0.1` only. To serve other machines:

- Replace `secrets/tls.crt` and `secrets/tls.key` with a certificate for the name
  clients use. The generated certificate is for local use.
- In `.env`, set `HADD_BIND_ADDR` to the address to listen on, and
  `HADD_WORKER_PUBLIC_ADDR` to the worker's name or address as clients see it,
  with port `9202`.
- Consider a cloud KMS in place of the `aead` keys, which sit in files on the
  host.
- Back up the `postgres-data` volume.

The connection from the controller to PostgreSQL is not encrypted. It stays on a
Compose network that only those two services join. Do not move the database to
another host without changing `sslmode` in `secrets/db-url`.

No `recovery` KMS key is configured, so nothing but a sign-in can administer the
installation.

## Upgrade

Back up the database first. Then, from the repository root, check out the new
version and repeat the build in step 1. In `deploy/compose`:

```bash
docker compose stop controller worker
docker compose build
docker compose run --rm db-init database migrate \
  -config /etc/hadd/controller.hcl -config /run/secrets/controller-kms
docker compose up -d
```

## Remove

`docker compose down` stops the services and keeps the data.
`docker compose down -v` also deletes the database.
