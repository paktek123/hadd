<img alt="hadd" src="hadd.png" width="300px"/>

# hadd (حَدّ)

[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors)](https://github.com/sponsors/paktek123)

hadd is a community-maintained fork of Boundary Community Edition (CE). HashiCorp is no longer updating Boundary CE, and the upstream repository has been archived. For now, this fork is maintained by [@paktek123](https://github.com/paktek123) with the help of Claude.

The project, the command line program and the Go module (`github.com/paktek123/hadd`) are all called hadd.

The community is free to contribute. Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

Documentation: <https://paktek123.github.io/hadd/>

## Status

- This fork is independent and is not affiliated with or supported by HashiCorp.
- There are no guarantees about release cadence, maintenance, or security patches.
- If you run this in production, evaluate whether it meets your operational, security, and compliance requirements.

## What is different from Boundary CE

- **Names.** The binary is `hadd` instead of `boundary`. Environment variables start with `HADD_` instead of `BOUNDARY_`, and the CLI warns when it sees an old one. The client cache directory is `~/.hadd`. Saved logins from `boundary` are not reused, so authenticate again.
- **Database.** The schema version table is `hadd_schema_version`. A database initialized by Boundary CE is not recognized, so initialize a new one.
- **Go module.** The main and `api` modules are under `github.com/paktek123/hadd`. The `sdk` module keeps `github.com/hashicorp/boundary/sdk`, because the external host and storage plugin libraries import it.
- **Target types.** hadd has `ssh`, `rdp`, `kubernetes`, `http`, `postgres`, `mysql` and `mongodb` targets next to `tcp`. `rdp` and `ssh` sessions are relayed as plain TCP unless the target injects a credential, in which case the worker logs in to the server itself. hadd can record `ssh` sessions that use an injected credential; it can record such `rdp` sessions too and download the screen as pictures with a page that plays them (not yet tried with a Windows server). On an `http` target the worker reads each request, can add a username and password or a bearer token (stored in hadd or issued by Vault) the user never sees, and writes an audit event for each one. On a `postgres`, `mysql` or `mongodb` target the worker logs in to the database with a user name and password the user never sees, and writes an audit event for each statement. For `kubernetes`, `http`, `postgres`, `mysql` and `mongodb` see the pages below.
- **Added features.** Each page below says what is working and what is not built yet, so read it before relying on a feature.

  | Feature | Page |
  |---|---|
  | Kubernetes targets | [docs/kubernetes-targets.md](docs/kubernetes-targets.md) |
  | HTTP targets: credential injection and per-request audit for web applications | [docs/connect-http.md](docs/connect-http.md) |
  | PostgreSQL and MySQL targets: credential injection and per-statement audit (tried with `psql` and `mysql` against PostgreSQL 17 and MySQL 8.4; not against managed database services) | [docs/database-targets.md](docs/database-targets.md) |
  | MongoDB targets: credential injection and per-command audit, with a fixed list of allowed commands (relay tried with `mongosh` against MongoDB 8.0) | [docs/database-targets.md](docs/database-targets.md) |
  | Just-in-time access requests | [docs/access-requests.md](docs/access-requests.md) |
  | Runbooks (a catalogue of pinned scripts, verified against allow-listed Git repositories; run over an `ssh` session after another user approves, with the CLI, SDK or HTTP API; approvers can also use the web UI) | [docs/runbooks.md](docs/runbooks.md) |
  | Target aliases | [docs/target-aliases.md](docs/target-aliases.md) |
  | Open a web application in your browser through a session | [docs/connect-http.md](docs/connect-http.md) |
  | OCI and Alibaba Cloud host catalogs | [docs/oci-and-alicloud-host-plugins.md](docs/oci-and-alicloud-host-plugins.md) |
  | AWS RDS host catalogs | [docs/aws-rds-host-plugin.md](docs/aws-rds-host-plugin.md) |
  | Kubernetes host catalogs (the operator allows private API server ranges) | [docs/kubernetes-host-plugin.md](docs/kubernetes-host-plugin.md) |
  | SSH credential injection: the worker logs in to the SSH server with a credential the user never sees | [docs/ssh-credential-injection.md](docs/ssh-credential-injection.md) |
  | SSH session recording to a storage bucket, with channel data and requests encrypted, and asciicast download (not yet tried against Amazon S3 or an S3-compatible server) | [docs/ssh-session-recording.md](docs/ssh-session-recording.md) |
  | RDP credential injection: the worker signs in to the RDP server with a credential the user never sees (not yet tried against Windows or `mstsc`) | [docs/rdp-credential-injection.md](docs/rdp-credential-injection.md) |
  | RDP session recording to a storage bucket, encrypted; download as pictures of the screen with a player page, no video file (not yet tried with a Windows server or a real bucket) | [docs/rdp-credential-injection.md](docs/rdp-credential-injection.md#session-recording) |
  | Connect to ClickHouse | [docs/connect-clickhouse.md](docs/connect-clickhouse.md) |
  | Connect to SQL Server | [docs/connect-mssql.md](docs/connect-mssql.md) |
  | Notifications for access requests and guardrail command reviews (webhook, Slack, Teams, email), and approving or denying access requests from Slack and Teams | [docs/notifier.md](docs/notifier.md) |
  | Data masking for `ssh` sessions with injected credentials and for `http`, `postgres` and `mysql` sessions, command guardrails for `ssh`, `postgres` and `mysql`, set in the controller configuration, where a rule can deny a command or statement, or hold an `ssh` command until a second user approves it, `hadd guardrail-reviews`; guardrail and masking rules can also be stored through the API, `hadd guardrail-rules`, `hadd masking-rules` and the web UI | [docs/masking-and-guardrails.md](docs/masking-and-guardrails.md) |
  | An AI analyzer that rates the risk of `ssh` commands and records them, refuses them or holds them until a second user approves, set in the controller and worker configuration | [docs/ai-analyzer.md](docs/ai-analyzer.md) |
  | Watch a live session, or moderate it: `hadd sessions watch` and `moderate`, and `ssh` targets that require a moderator (recorded `ssh` sessions only) | [docs/live-sessions.md](docs/live-sessions.md) |
  | Multi-factor authentication (TOTP) for password accounts: users set up and remove the factor over the API, CLI or web UI and sign in with a code from the CLI or web UI; administrators can reset a lost factor. A target of any type can require that the person connecting signed in with a second factor recently (`-mfa-max-age-seconds`) | [docs/mfa.md](docs/mfa.md) |
  | External policy engine for session authorization | [docs/policy-engine.md](docs/policy-engine.md) |
  | SCIM provisioning of users and groups for OIDC and LDAP auth methods; only provisioned users can sign in with such a method unless turned off (not yet tried against Okta or Entra ID themselves) | [docs/scim.md](docs/scim.md) |
  | SAML login, managed with the web UI, API and CLI, with managed groups from the API and CLI | [docs/saml.md](docs/saml.md) |
  | SIEM event sinks | [docs/event-sinks.md](docs/event-sinks.md) |

- **Deployment.** [deploy/compose/](deploy/compose/) starts a controller, a worker and PostgreSQL with Docker Compose from a binary you build, with secrets that you generate; see [docs/docker-compose.md](docs/docker-compose.md). It has not yet been run with Docker. [deploy/kubernetes/](deploy/kubernetes/) holds Kubernetes manifests for a controller and a worker that use your own PostgreSQL database; see [docs/kubernetes-deploy.md](docs/kubernetes-deploy.md). [deploy/helm/hadd](deploy/helm/hadd) is a Helm chart for the same, also against your own database; see [docs/kubernetes-helm.md](docs/kubernetes-helm.md). CI runs the manifests and the chart on a kind cluster, opens a `tcp` session, runs the upgrade steps with the same build and opens one again; other clusters and an upgrade between releases are not covered. There is no published image yet ([#1256](https://github.com/paktek123/hadd/issues/1256)).
<<<<<<< HEAD
- **Web UI.** Its source is in [hadd-ui/](hadd-ui/), with the hadd name, artwork and hadd light and dark colors. It creates `rdp` targets and `ssh` targets with their host key policy, adds screens for `kubernetes`, `http`, `postgres`, `mysql` and `mongodb` targets, access requests, runbooks, auth tokens, scope encryption keys, monthly active users, the worker certificate authority, controller-led workers and OCI, Alibaba Cloud and Kubernetes host catalogs, and shows and searches target aliases. It manages SAML auth methods and signs in with them. Users of password accounts set up and remove a second factor, an administrator can reset one, and a target of any type can be set to require a recent one. It turns on `ssh` session recording, manages storage buckets and lists, plays and downloads `ssh` session recordings and shows which masking rule sets each was given. It downloads `rdp` session recordings. It manages stored guardrail and masking rules, and lists, approves and denies guardrail command reviews. A live `ssh` session offers the command that watches or moderates it. Targets can be pinned in the browser and the list filtered to them. Each target card gives the `hadd connect` command, or offers an access request to a user who may not connect.
=======
- **Web UI.** Its source is in [hadd-ui/](hadd-ui/), with the hadd name, artwork and hadd light and dark colors. It creates `rdp` targets and `ssh` targets with their host key policy, adds screens for `kubernetes`, `http`, `postgres` and `mysql` targets, access requests, runbooks, auth tokens, scope encryption keys, monthly active users, the worker certificate authority, controller-led workers and OCI, Alibaba Cloud and Kubernetes host catalogs, and shows and searches target aliases. It manages SAML auth methods and signs in with them. Users of password accounts set up and remove a second factor, an administrator can reset one, and a target of any type can be set to require a recent one. It turns on `ssh` session recording, manages storage buckets and lists, plays and downloads `ssh` session recordings and shows which masking rule sets each was given. It manages stored guardrail and masking rules, and lists, approves and denies guardrail command reviews. Targets can be pinned in the browser and the list filtered to them. A project's navigation lists targets, sessions and access requests first and groups the rest under Admin. Each target card gives the `hadd connect` command, or offers an access request to a user who may not connect.
- **Web UI.** Its source is in [hadd-ui/](hadd-ui/), with the hadd name, artwork and hadd light and dark colors. It creates `rdp` targets and `ssh` targets with their host key policy, adds screens for `kubernetes`, `http`, `postgres` and `mysql` targets, access requests, runbooks, auth tokens, scope encryption keys, monthly active users, the worker certificate authority, controller-led workers and OCI, Alibaba Cloud and Kubernetes host catalogs, and shows and searches target aliases. It manages SAML auth methods and signs in with them. Users of password accounts set up and remove a second factor, an administrator can reset one, and a target of any type can be set to require a recent one. It turns on `ssh` session recording, manages storage buckets and lists, plays and downloads `ssh` session recordings and shows which masking rule sets each was given. It manages stored guardrail and masking rules, and lists, approves and denies guardrail command reviews. A live `ssh` session offers the command that watches or moderates it. Targets can be pinned in the browser and the list filtered to them.
- **Web UI.** Its source is in [hadd-ui/](hadd-ui/), with the hadd name, artwork and hadd light and dark colors. It creates `rdp` targets and `ssh` targets with their host key policy, adds screens for `kubernetes`, `http`, `postgres` and `mysql` targets, access requests, runbooks, auth tokens, scope encryption keys, monthly active users, the worker certificate authority, controller-led workers and OCI, Alibaba Cloud and Kubernetes host catalogs, and shows and searches target aliases. It manages SAML auth methods and signs in with them. Users of password accounts set up and remove a second factor, an administrator can reset one, and a target of any type can be set to require a recent one. It turns on `ssh` session recording, manages storage buckets and lists, plays and downloads `ssh` session recordings and shows which masking rule sets each was given. It downloads `rdp` session recordings. It manages stored guardrail and masking rules, and lists, approves and denies guardrail command reviews. A live `ssh` session offers the command that watches or moderates it. Targets can be pinned in the browser and the list filtered to them. Each target card gives the `hadd connect` command, or offers an access request to a user who may not connect.
>>>>>>> origin/main
- **Releases.** hadd publishes its own [releases](https://github.com/paktek123/hadd/releases) with `SHA256SUMS`. Starting with the next release after 0.22.5, the binaries include the web UI and `SHA256SUMS` is signed; see [docs/release-process.md](docs/release-process.md). Until then, build from source with `make build` to get the web UI.

### Work in progress

Parts of the following are merged, but you cannot use them yet. The designs are in [docs/rfc/](docs/rfc/).

- Analyzer rules managed through the API

## HashiCorp Vault compatibility

hadd supports the newest patch of each Vault release line that HashiCorp still supports. A line is added when the compatibility tests pass for it, and dropped when HashiCorp ends support for it.

hadd's Vault credential stores and libraries are tested in CI against the releases below. Other releases may work but are not tested: the controller writes a system event when a credential store's server is on a release line (major.minor) that is not listed, and carries on.

| Server | Tested version | Behaviour changes |
|---|---|---|
| `vault` | 2.2.3 | None found: the existing Vault tests passed without changes. |
| `vault` | 1.21.4 | None found. |
| `vault` | 1.19.5 | None found. |

A few tests start an older release of their own (1.12.2 or 1.20.0) for the case they cover; that does not make those releases supported.

The list lives in [internal/credential/vaultversions/versions.txt](internal/credential/vaultversions/versions.txt), and a test fails when this table and the list differ.

### Which lines HashiCorp supports

Checked on 2026-12-27, against what IBM publishes for Vault Enterprise. Those pages state no support window for the community edition, which hadd's tests run, so hadd applies the same lines to it, using the newest community patch of each.

| Line | HashiCorp support | Source |
|---|---|---|
| 2.x | Generally available 2026-04-14, two years of base support for the major release. Minor releases do not start a new support period, so hadd tests the newest 2.x release. | [IBM Vault Self-Managed 2.x.x](https://www.ibm.com/support/pages/ibm-vault-self-managed2xx) |
| 1.21 | Until 2027-04-30. | [IBM lifecycle addendum](https://www.ibm.com/support/pages/ibm-hashicorp-self-managed-product-support-lifecycle-addendum) |
| 1.19 (long-term support) | Until 2027-10-31. | [IBM lifecycle addendum](https://www.ibm.com/support/pages/ibm-hashicorp-self-managed-product-support-lifecycle-addendum) |

1.20 (ended 2026-10-31) and 1.16 (ended 2026-04-30) are no longer supported, and 1.17 and 1.18 are not in the addendum.

## Build and test

You need the Go version in [.go-version](.go-version).

```bash
make build-no-ui
```

This builds the binary into `bin/hadd` without the admin UI. `make build` also builds the UI, which needs a Node toolchain. Tests need PostgreSQL:

```bash
make test-database-up
make test
```

To run one package, use `go test -run TestName ./internal/pkg/...`. See [CLAUDE.md](CLAUDE.md) for the formatting, linting and code generation commands.

## Licensing

Most of the code is upstream Boundary code under BUSL-1.1 or MPL-2.0. Code written for this fork is MIT. [NOTICE.md](NOTICE.md) lists which packages are which.
