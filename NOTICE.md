# Licensing notice

hadd is a community-maintained fork of HashiCorp Boundary. The
repository contains two kinds of code, and they are licensed differently.

## Code written for this fork: MIT

Files that were written from scratch for this fork carry the header

```go
// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT
```

and are licensed under the MIT License. The license text is in
[`LICENSE`](LICENSE) (the repository's license file) and in
[`LICENSES/MIT.txt`](LICENSES/MIT.txt). At the time of writing these are the Go
files in:

- `internal/accessrequest`
- the access request API protos (`internal/proto/controller/api/resources/accessrequests`, `internal/proto/controller/api/services/v1/access_request_service.proto`) and their generated code (`sdk/pbs/controller/api/resources/accessrequests`, `internal/gen/controller/api/services/access_request_service*.go`)
- `internal/runbook` (including `source` and `approval`), its migrations `internal/db/schema/migrations/oss/postgres/115`, `154`, `160`, `165` and `174` and its sqltest `internal/db/sqltest/tests/runbook`
- `internal/db/schema/migrations/oss/postgres/116` (access request terminal-state fix, replaces a function from upstream-headed migration 114)
- `internal/daemon/controller/handlers/runbooks`
- the runbook API protos (`internal/proto/controller/api/resources/runbooks`, `internal/proto/controller/api/services/v1/runbook_service.proto`) and their generated code (`sdk/pbs/controller/api/resources/runbooks`, `internal/gen/controller/api/services/runbook_service*.go`)
- `internal/masking`, its migrations `internal/db/schema/migrations/oss/postgres/153`, `159` and `163`, its sqltests `internal/db/sqltest/tests/masking` and `internal/db/sqltest/tests/recording/recording_session_masking.sql`, and `internal/recording/maskingrecord`
- `api/maskingrules`, `internal/cmd/commands/maskingrulescmd`, `internal/daemon/controller/handlers/maskingrules`, the masking rule API protos (`internal/proto/controller/api/resources/maskingrules`, `internal/proto/controller/api/services/v1/masking_rule_service.proto`) and their generated code (`sdk/pbs/controller/api/resources/maskingrules`, `internal/gen/controller/api/services/masking_rule_service*.go`)
- `internal/guardrails`, its migrations `internal/db/schema/migrations/oss/postgres/133`, `137`, `155`, `158`, `164`, `167` and `168` and its sqltests `internal/db/sqltest/tests/guardrails`
- the guardrail review API, SDK and CLI: `api/guardrailreviews`, `internal/cmd/commands/guardrailreviewscmd`, `internal/daemon/controller/handlers/guardrailreviews`, its protos (`internal/proto/controller/api/resources/guardrailreviews`, `internal/proto/controller/api/services/v1/guardrail_review_service.proto`) and their generated code (`sdk/pbs/controller/api/resources/guardrailreviews`, `internal/gen/controller/api/services/guardrail_review_service*.go`), and `internal/tests/api/guardrailreviews`
- `internal/dbaudit`
- `internal/daemon/worker/proxy/mysql`
- `internal/daemon/worker/proxy/mssql` and the sqltest
  `internal/db/sqltest/tests/target/target_mssql.sql`
- `internal/daemon/worker/proxy/mongodb`
- `internal/daemon/worker/proxy/redis`
- `internal/daemon/worker/proxy/dbinput`
- `internal/daemon/worker/proxy/sessionguard`
- `internal/daemon/controller/handlers/targets/database`
- `internal/daemon/worker/proxy/database`
- `internal/daemon/worker/proxy/httpproxy/requestaudit`
- `internal/daemon/worker/proxy/httpproxy/handler`
- `internal/policyhook`
- `internal/credential/vaultversions`
- `internal/host/kubediscovery`
- `internal/host/awsrds` and `plugins/boundary/mains/awsrds`
- `internal/host/kubecatalog`
- `internal/host/ocicompute` and `plugins/boundary/mains/oci`
- `internal/host/alicloudecs` and `plugins/boundary/mains/alicloud`
- `internal/notify` (including `slack` and `teams`), and `chat_callback*.go` in `internal/cmd/config` and `internal/daemon/controller`
- `internal/netguard`
- `internal/daemon/worker/proxy/rdp`, and `rdp_recording*.go` in `internal/daemon/worker`
- `internal/rdpbitmap` and `scripts/rdp-decoder.sh`
- `internal/daemon/worker/proxy/httpproxy/upstream`
- `internal/aianalyzer`, its migration `internal/db/schema/migrations/oss/postgres/173` and its sqltests `internal/db/sqltest/tests/analyzer`
- `internal/daemon/worker/observe`
- `internal/daemon/controller/observing`
- `api/sessions/observe.go`, `watch*.go` in `internal/cmd/commands/sessionscmd`, and `internal/termfilter`
- `internal/daemon/worker/proxy/httpproxy/rewrite`
- `internal/auth/mfa`
- `internal/scim`
- `internal/session/observation`
- `internal/session/repository_moderation.go`, its migration
  `internal/db/schema/migrations/oss/postgres/151`, its sqltest
  `internal/db/sqltest/tests/session/session_moderation.sql` and
  `internal/tests/api/observe`, and `internal/daemon/worker/moderation.go`
- `internal/target/tlstrust`
- `internal/target/repository_moderation.go` and
  `internal/target/ssh/moderation.go`
- `internal/auth/saml`
- `internal/daemon/worker/proxy/postgres/upstreamauth`
- `internal/daemon/worker/proxy/postgres`
- `internal/event/syslogfmt`
- `internal/event/syslogsink`
- `internal/event/httpsink`
- `internal/event/sinkqueue`
- `internal/event/netsink`
- `internal/daemon/worker/proxy/httpproxy/guard`
- `internal/event/otlpjson`
- in `internal/event`: `sink_network_config*.go`; in `internal/cmd/config`: `sink_network*.go`
- `internal/daemon/worker/recording/{finalize,scratch,upload,bsrfs}`
- `internal/daemon/worker/proxy/ssh` and `internal/daemon/worker/proxy/kube`
- `internal/daemon/worker/proxy/rulesets` (session rule set verifier)
- `internal/daemon/worker/proxy/selection` (proxy handler selection)
- `internal/bsr/playback`, `internal/bsr/rdp`, `internal/bsr/kube` and `internal/bsr/ssh/recorder`
- `internal/recording/playback`
- in `internal/cmd/commands/connect`: `kube_credentials*.go`, `kubeconfig*.go`,
  `ssh_known_hosts*.go`, `ssh_pinned*.go` and the `kubecreds` package

## The web UI: `hadd-ui/`

`hadd-ui/` is a copy of `hashicorp/boundary-ui` at commit
`2766be2c2e941020878f837af6188eb500579e31`, under the Business Source License
1.1 in [`hadd-ui/LICENSE`](hadd-ui/LICENSE). Its files keep their headers and
license, and the MIT license of this repository does not apply to them. Files
written from scratch for hadd there carry the MIT header. The license does not
grant the upstream names, logos or other trademarks.

## Upstream code: original license

Everything else is upstream HashiCorp Boundary code, or adapted from it, and
keeps its original copyright header and license:

- Most files are copyright IBM Corp. under the Business Source License 1.1
  (SPDX `BUSL-1.1`), with IBM Corp. as Licensor. The files under `api/`, `sdk/`
  and the other paths marked as MPL-2.0 in `.copywrite.hcl` are under the
  Mozilla Public License 2.0.
- The MIT License in this repository cannot change the license of those files.
  Only their copyright holder can do that. Their headers must not be removed or
  changed.
- The text of the Business Source License 1.1 that was the repository's
  `LICENSE` before the MIT text replaced it is available from git history
  (`git show 7709ad649^:LICENSE`) and at <https://mariadb.com/bsl11/>.
- Files adapted from upstream files (for example the `ssh` and `rdp` target
  types, which are copied from the `tcp` target type, and their handlers) are
  derivative works and also keep the upstream headers.

## New files

A new file gets the MIT header above only if it is original to this fork. A file
that is copied or adapted from an upstream file keeps the upstream header. When
you add a new package of original files, add it to the list above and to
`header_ignore` in `.copywrite.hcl`, so that `copywrite headers` does not rewrite
the headers.
