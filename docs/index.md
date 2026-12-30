# hadd

hadd is a community-maintained fork of Boundary Community Edition (CE). HashiCorp
is no longer updating Boundary CE, and the upstream repository has been
archived. The project, the command line program and the Go module
(`github.com/paktek123/hadd`) are all called hadd.

This fork is independent and is not affiliated with or supported by HashiCorp.
There are no guarantees about release cadence, maintenance or security patches.
If you run it in production, check that it meets your operational, security and
compliance requirements.

The source, issues and pull requests are on
[GitHub](https://github.com/paktek123/hadd). See
[CONTRIBUTING.md](https://github.com/paktek123/hadd/blob/main/CONTRIBUTING.md)
to contribute.

## What is different from Boundary CE

- **Names.** The binary is `hadd` instead of `boundary`. Environment variables
  start with `HADD_` instead of `BOUNDARY_`, and the client cache directory is
  `~/.hadd`. Saved logins from `boundary` are not reused.
- **Database.** The schema version table is `hadd_schema_version`. A database
  initialized by Boundary CE is not recognized, so initialize a new one.
- **Go module.** The main and `api` modules are under
  `github.com/paktek123/hadd`. The `sdk` module keeps
  `github.com/hashicorp/boundary/sdk`, because the external host and storage
  plugin libraries import it.
- **Added features.** Each page below says what works and what is not built yet.
  Read it before relying on a feature.

## Deploy

Run hadd with [Docker Compose](docker-compose.md), with
[Kubernetes manifests](kubernetes-deploy.md) or with a
[Helm chart](kubernetes-helm.md).

## Added features

| Feature | Page |
|---|---|
| Just-in-time access requests | [Access requests](access-requests.md) |
| Multi-factor authentication for password accounts | [Multi-factor authentication](mfa.md) |
| SSH credential injection | [SSH credential injection](ssh-credential-injection.md) |
| RDP credential injection | [RDP credential injection](rdp-credential-injection.md) |
| Runbooks | [Runbooks](runbooks.md) |
| Kubernetes targets | [Kubernetes targets](kubernetes-targets.md) |
| Kubernetes host catalogs | [Kubernetes host catalogs](kubernetes-host-plugin.md) |
| Target aliases | [Target aliases](target-aliases.md) |
| SSH session recording | [SSH session recording](ssh-session-recording.md) |
| Storage buckets for session recordings | [Storage buckets](storage-buckets.md) |
| Open a web application in your browser | [hadd connect http](connect-http.md) |
| OCI and Alibaba Cloud host catalogs | [OCI and Alibaba Cloud host catalogs](oci-and-alicloud-host-plugins.md) |
| AWS RDS host catalogs | [AWS RDS host catalogs](aws-rds-host-plugin.md) |
| Connect to ClickHouse | [hadd connect clickhouse](connect-clickhouse.md) |
| Connect to SQL Server | [hadd connect mssql](connect-mssql.md) |
| Data masking and command guardrails | [Masking and guardrails](masking-and-guardrails.md) |
| AI statement analyzer for `ssh` commands | [AI statement analyzer](ai-analyzer.md) |
| Notifier configuration | [Notifier](notifier.md) |
| Policy engine configuration | [Policy engine](policy-engine.md) |
| SCIM user and group provisioning | [SCIM provisioning](scim.md) |
| SIEM event sinks | [Event sinks](event-sinks.md) |

## Build and test

Build the binary without the admin UI:

```bash
make build-no-ui
```

The binary is `bin/hadd`. Tests need PostgreSQL:

```bash
make test-database-up
make test
```

## Licensing

Most of the code is upstream Boundary code under BUSL-1.1 or MPL-2.0. Code
written for this fork is MIT.
[NOTICE.md](https://github.com/paktek123/hadd/blob/main/NOTICE.md) lists which
packages are which.
