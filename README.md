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
- **Added features.** Each page below says what is working and what is not built yet, so read it before relying on a feature.

  | Feature | Page |
  |---|---|
  | Just-in-time access requests | [docs/access-requests.md](docs/access-requests.md) |
  | Runbooks | [docs/runbooks.md](docs/runbooks.md) |
  | Target aliases | [docs/target-aliases.md](docs/target-aliases.md) |
  | OCI and Alibaba Cloud host catalogs | [docs/oci-and-alicloud-host-plugins.md](docs/oci-and-alicloud-host-plugins.md) |
| Connect to ClickHouse | [docs/connect-clickhouse.md](docs/connect-clickhouse.md) |
| Connect to SQL Server | [docs/connect-mssql.md](docs/connect-mssql.md) |
  | Notifier configuration | [docs/notifier.md](docs/notifier.md) |
  | Policy engine configuration | [docs/policy-engine.md](docs/policy-engine.md) |
  | SIEM event sinks | [docs/event-sinks.md](docs/event-sinks.md) |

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
