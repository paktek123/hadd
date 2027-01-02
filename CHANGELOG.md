# Hadd CHANGELOG

Canonical reference for changes, improvements, and bugfixes for Boundary.

## Unreleased (hadd)

This section covers changes made in the community-maintained hadd
fork, which is independent of HashiCorp.

* web UI: create, view and edit `redis` targets and add their injected user name and password credential. Refs #1378.
* guardrails: `deny` rules now apply to `mssql` targets, from the controller configuration, the API, `hadd guardrail-rules` and the web UI. Where a rule applies, the worker also refuses requests it cannot inspect, including `sp_execute`, cursors and other procedure calls. An `all_targets` rule written for `ssh` now applies to SQL Server statements. Upgrade the workers that serve `mssql` targets first: an older one gets no connection to a target with rules. (#1442)
* docs: the SSH credential injection page now covers why to use it, use cases, CLI, API and SDK examples, refusals and audit events.
* docs: the RDP credential injection page now covers why to use it, use cases, more CLI and API examples and the refusals.
* docs: the storage buckets page now covers why to use it, use cases, an API example and a configuration reference.
* docs: the SAML page now has a business case, use cases and a configuration reference, and states its limits instead of a list of unbuilt features.
* docs: the SCIM page now covers why to use it, use cases, API examples and a configuration reference.
* Kubernetes recording (not yet usable): a library turns the recorded terminal streams of a `kubernetes` session into an asciicast after checking the signed checksums. Nothing calls it yet, and `enable_session_recording` is still refused on `kubernetes` targets. Refs #1398.
* Kubernetes recording (not yet usable): the worker library that relays an `exec` or `attach` WebSocket through the recorder, forwarding a message only after it is recorded. Nothing calls it yet, and `enable_session_recording` is still refused on `kubernetes` targets. Refs #1396.
* MFA (not yet usable): the CLI side library of the security key browser hand-off: verifier, comparison code and the loopback listener. Nothing calls it yet. Refs #50.
* docs: the WebAuthn design records the security decisions and is approved for building (`docs/rfc/webauthn.md`). Refs #50.
* auth: the second factor's attempt counters, recovery codes and used challenges now belong to the password account (new migration 177), as groundwork for security keys. Behaviour does not change. The old columns are dropped, so stop all controllers before you run `hadd database migrate`. (#1464)
* tests: the guardrail rule API test now expects `deny` rules for `mssql` targets to be accepted. Refs #1442.
* ui: watch a live `ssh` session in the browser, read only, from the **Watch** dialog of the sessions page. The worker needs a `browser_observer` listener and the web UI content security policy must allow it (docs/live-sessions.md). (#1410)

## 0.24.0 (2027/01/01)

### Major changes

* Approvers can approve or deny access requests with buttons in Slack, using `provider = "slack"` in a `chat_callback` block (docs/notifier.md). (#90) ([PR #1188](https://github.com/paktek123/hadd/pull/1188))
* feat: users can enrol and remove their own second factor, over the API and with `hadd accounts enrol-mfa` and `remove-mfa`. Refs #52. ([PR #1084](https://github.com/paktek123/hadd/pull/1084))
* feat: an administrator can reset a lost second factor, with a grant that names `reset-mfa`. `actions=*` does not include it. Refs #52. ([PR #1084](https://github.com/paktek123/hadd/pull/1084))
* feat: the controller configuration accepts `analyzer_rules` and the worker configuration `analyzer_model`: a language model rates `ssh` commands on sessions with injected credentials, and the worker records or refuses them. Targets named by a rule get no other sessions, and none through a worker without a model. See [docs/ai-analyzer.md](docs/ai-analyzer.md). Part of #1029. ([PR #1198](https://github.com/paktek123/hadd/pull/1198))
* scim: identity providers can now be set up. `hadd auth-methods
  create-scim-token`, `list-scim-tokens` and `revoke-scim-token` manage the
  tokens of an OIDC or LDAP auth method. The grant must name the action;
  `actions=*` does not include them. SCIM requests are limited per client
  address and in total. See `docs/scim.md`. ([PR #1232](https://github.com/paktek123/hadd/pull/1232))
* Storage buckets: the API creates, reads, lists, updates and deletes them in the global scope and orgs, using the `aws` plugin (which also serves S3-compatible stores). Only a static `access_key_id` and `secret_access_key` pair is accepted, not `role_arn`. The controller itself calls the store, whatever the bucket's worker filter says, and the plugin rotates the key unless `disable_credential_rotation` is set. Nothing records into a bucket yet. ([#1183](https://github.com/paktek123/hadd/issues/1183)) ([PR #1235](https://github.com/paktek123/hadd/pull/1235))
* `postgres` and `mysql` targets can be created with the API, CLI and SDK. The worker logs in to the database with an injected user name and password over verified TLS and writes an audit event for each statement. Sessions are refused while audit events are disabled unless the worker sets `allow_unaudited_database_sessions`. See docs/database-targets.md (#30, #33). ([PR #1244](https://github.com/paktek123/hadd/pull/1244))
* Guardrail deny rules can be stored through the API, the Go SDK and
  `hadd guardrail-rules`, and apply to `ssh` sessions with injected credentials
  without a configuration change. A rule names its ssh targets. It needs a grant
  that names `type=guardrail-rule` (`type=*` does not cover it), and a user who
  could connect to a covered target cannot weaken it. `require_review` and
  other selectors are refused. Adds migration 145.
  See [docs/masking-and-guardrails.md](docs/masking-and-guardrails.md). ([PR #1247](https://github.com/paktek123/hadd/pull/1247))
* New command `hadd sessions watch -id <session>` shows the terminal output of
  another user's live session. Only text, colors, cursor movement and screen
  editing reach the watcher's terminal. No target accepts session recording yet,
  so no session can be watched for now
  ([#74](https://github.com/paktek123/hadd/issues/74)). ([PR #1271](https://github.com/paktek123/hadd/pull/1271))
* `rdp` targets accept one injected `username_password` or `username_password_domain` credential, and store the CA certificate and TLS server name that verify the server. The worker signs in to the server; the user never sees the password. Not yet tried against Windows or `mstsc` ([#36](https://github.com/paktek123/hadd/issues/36)). ([PR #1282](https://github.com/paktek123/hadd/pull/1282))
* feat: SAML auth methods can be created, read, listed, activated, made primary and deleted with the API, SDK and CLI, and `hadd authenticate saml` signs in. See [docs/saml.md](docs/saml.md); the web UI cannot use them yet. Users whose primary account is a SAML one now have a login name, and an account without a user is refused at sign-in as such (migration 146). Refs #49. ([PR #1255](https://github.com/paktek123/hadd/pull/1255)) ([PR #1273](https://github.com/paktek123/hadd/pull/1273))
* feat: SAML auth methods can be created, read, listed, activated, made primary and deleted with the API, SDK and CLI, and `hadd authenticate saml` signs in. See [docs/saml.md](docs/saml.md). Users whose primary account is a SAML one now have a login name, and an account without a user is refused at sign-in as such (migration 146). Refs #49. ([PR #1255](https://github.com/paktek123/hadd/pull/1255)) ([PR #1273](https://github.com/paktek123/hadd/pull/1273))
* New command `hadd sessions moderate -id <session>` joins another user's live
  session as its moderator and shows its output; `hadd sessions cancel` ends it.
  Documented in [docs/live-sessions.md](docs/live-sessions.md). No target accepts
  session recording yet, so no session can be moderated for now
  ([#74](https://github.com/paktek123/hadd/issues/74)). ([PR #1281](https://github.com/paktek123/hadd/pull/1281))
* feat: `ssh` targets accept `enable_session_recording` and `storage_bucket_id`, so sessions with an injected credential are recorded and uploaded to the storage bucket. Both are set by update, and need a host key policy and one injected application credential source, which can then not be removed while the target records. A session that should be recorded but has no injected credential is refused. There is no playback yet, and recording records stay `started` ([#1307](https://github.com/paktek123/hadd/issues/1307)). **Upgrade all controllers, then all workers, before you turn recording on.** ([#11](https://github.com/paktek123/hadd/issues/11)) ([PR #1310](https://github.com/paktek123/hadd/pull/1310)) ([PR #1311](https://github.com/paktek123/hadd/pull/1311))
* feat: `ssh` targets accept `enable_session_recording` and `storage_bucket_id`, so sessions with an injected credential are recorded and uploaded to the storage bucket. Both are set by update, and need a host key policy and one injected application credential source, which can then not be removed while the target records. A session that should be recorded but has no injected credential is refused. There is no playback yet. **Upgrade all controllers, then all workers, before you turn recording on.** ([#11](https://github.com/paktek123/hadd/issues/11)) ([PR #1310](https://github.com/paktek123/hadd/pull/1310)) ([PR #1311](https://github.com/paktek123/hadd/pull/1311))
* feat: `hadd session-recordings download` returns an uploaded `ssh` session recording as an asciicast, by recording id or session id, after checking the objects it reads against its signatures. It needs the `download` action, which existing `actions=*` grants include, and every controller needs the same `bsr` kms as the workers. The id of a recorded session is now kept after the session is deleted; recordings of sessions deleted before this upgrade cannot be downloaded. ([#14](https://github.com/paktek123/hadd/issues/14)) ([PR #1320](https://github.com/paktek123/hadd/pull/1320))
* feat: SAML managed groups. A SAML auth method can name the assertion attribute holding a user's groups, and managed groups filter it at each sign-in to grant roles (migration 162). See [docs/saml.md](docs/saml.md). The web UI can add them to roles and lists them there. Refs #45, #49. ([PR #1336](https://github.com/paktek123/hadd/pull/1336))
* `rdp` targets with an injected credential can record their sessions: set `enable_session_recording` and `storage_bucket_id` with an update. The credential can then be replaced but not removed, and a session that can not be recorded is refused. An `rdp` recording can not be played back or downloaded yet (#38). ([PR #1346](https://github.com/paktek123/hadd/pull/1346))
* Masking rules can be stored through the API, the Go SDK and `hadd masking-rules`. They name targets, only add redactions and need an explicit `masking-rule` grant, which `type=*` does not cover. Run `hadd database migrate`. Closes #1261. ([PR #1335](https://github.com/paktek123/hadd/pull/1335))
* Guardrails: add the API to list, read, approve and deny command reviews (`/v1/guardrail-reviews`), with a new `guardrail-review` grant type that `type=*` does not cover. Adds a database migration. `require_review` is still refused ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1345](https://github.com/paktek123/hadd/pull/1345))
* Guardrails: add `hadd guardrail-reviews` (`list`, `read`, `approve`, `deny`) and the Go SDK package `api/guardrailreviews` for command reviews. No review is created yet, as `require_review` is still refused ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1358](https://github.com/paktek123/hadd/pull/1358))
* Guardrails: a `require_review` rule of the controller configuration is now accepted. A matched `ssh` command is refused and a review is recorded; once another user approves it (`hadd guardrail-reviews`), the same command runs one time. Workers that cannot ask for approvals refuse such sessions, so upgrade workers first. Stored guardrail rules still refuse `require_review` ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1362](https://github.com/paktek123/hadd/pull/1362))
* AI analyzer rules can use `require_approval`: the command is refused until another user approves it with `hadd guardrail-reviews`, then runs once. Upgrade controllers and workers before adding such a rule. Closes #1253. ([PR #1366](https://github.com/paktek123/hadd/pull/1366))
* feat: step-up MFA. A target can set `mfa_max_age_seconds` (`-mfa-max-age-seconds`, at most 12h) so that authorizing a session needs a sign-in with a second factor no older than that (migration 166). See [docs/mfa.md](docs/mfa.md). Refs #50. ([PR #1361](https://github.com/paktek123/hadd/pull/1361))
* runbooks: Runbooks can be run over an `ssh` session through the HTTP API: ask with `POST /v1/runbooks/{id}:execute`, list runs with `GET /v1/runbooks/runs`, and another user reads and approves at `/v1/runbooks/runs/{id}:read` and `:approve`; the requester then sends `hadd-runbook-run` over that session. Asking needs the `execute` action and deciding the `approve` action on the runbook, named in the grant: `actions=*` and `type=*` include neither. Audit events must be on. The CLI and web UI have no run support yet, and a run's exit status is not recorded (Refs #1218). ([PR #1388](https://github.com/paktek123/hadd/pull/1388)) ([PR #1390](https://github.com/paktek123/hadd/pull/1390))
* Guardrails: rules stored through the API or `hadd guardrail-rules` (new `-action` flag) can be `require_review`. Run `hadd database migrate`, and upgrade workers before adding such a rule. The web UI creates `deny` rules only ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1381](https://github.com/paktek123/hadd/pull/1381)) ([PR #1392](https://github.com/paktek123/hadd/pull/1392))
* cli: `hadd runbooks run` asks for a runbook run with `-param name=value`, and `list-runs`, `read-run`, `approve-run` and `deny-run` let another user decide it. The Go SDK has `RequestRun`, `ListRuns`, `ReadRun` and `DecideRun` (Refs #1220). ([PR #1389](https://github.com/paktek123/hadd/pull/1389))
* Guardrails: rules stored through the API or `hadd guardrail-rules` (new `-action` flag) can be `require_review`. Run `hadd database migrate`, and upgrade workers before adding such a rule ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1381](https://github.com/paktek123/hadd/pull/1381)) ([PR #1392](https://github.com/paktek123/hadd/pull/1392))
* runbooks: Runbooks can be run over an `ssh` session through the HTTP API: ask with `POST /v1/runbooks/{id}:execute`, list runs with `GET /v1/runbooks/runs`, and another user reads and approves at `/v1/runbooks/runs/{id}:read` and `:approve`; the requester then sends `hadd-runbook-run` over that session. Asking needs the `execute` action and deciding the `approve` action on the runbook, named in the grant: `actions=*` and `type=*` include neither. Audit events must be on. A run's exit status is not recorded (Refs #1218). ([PR #1388](https://github.com/paktek123/hadd/pull/1388)) ([PR #1390](https://github.com/paktek123/hadd/pull/1390))
* controller: the recording of an `rdp` session downloads as a zip of PNG pictures of the screen (`hadd session-recordings download -mime-type application/zip`), with the `download-rdp` grant. Only what the server drew is read, not what the user typed, and bitmaps are decoded in the WebAssembly sandbox. Not yet tried with a recording of a Windows server. There is no video playback. Refs #39. ([PR #1403](https://github.com/paktek123/hadd/pull/1403))
* MongoDB targets (`mongodb`): the worker signs in with an injected user name and
  password and audits each command. Create them with `hadd targets create
  mongodb` and connect with `hadd connect mongo`. The relay also refuses
  transaction fields and NUL bytes in database and collection names (#1377). ([PR #1413](https://github.com/paktek123/hadd/pull/1413))
* A `redis` target type, in the API, SDK and CLI: the worker signs in to the
  server with an injected password, audits each command without its arguments
  and refuses scripts and administrative commands, now including `FLUSHALL`
  and `FLUSHDB`. A session given masking or guardrail rules is refused. See
  [database targets](docs/database-targets.md#redis).
  ([#1375](https://github.com/paktek123/hadd/issues/1375)) ([PR #1412](https://github.com/paktek123/hadd/pull/1412))
* feat: a `kubernetes` target can inject a bearer token at the worker, so that the user never receives the cluster credential. These sessions are not audited or recorded yet. See [docs/kubernetes-targets.md](docs/kubernetes-targets.md#inject-the-credential). Refs #1394, #1350. ([PR #1420](https://github.com/paktek123/hadd/pull/1420))
* feat: `mssql` targets. The worker signs in to SQL Server with an injected user name and password and writes an audit record for each command (migration 175). SQL text is not filtered: user switching is bounded by the permissions of the injected login. See [docs/database-targets.md](docs/database-targets.md). Not yet tried against a real SQL Server. Closes #1372. ([PR #1419](https://github.com/paktek123/hadd/pull/1419))

### Minor changes and bug fixes

* cli: `hadd credential-stores update vault -vault-tls-skip-verify=false` now
  turns TLS verification back on. Before, `false` was never sent, so the stored
  setting stayed. If you tried to turn it off with the CLI, check the store. ([PR #1200](https://github.com/paktek123/hadd/pull/1200))
* cli: `-vault-client-certificate-key` on vault credential stores now sends the
  key. Before, it sent the value of `-vault-client-certificate` in its place. ([PR #1203](https://github.com/paktek123/hadd/pull/1203))
* fix: `hadd connect ssh` uses a brokered private key or username on `ssh` targets, as it does on `tcp` targets, when the worker is not signing in for the user. `-style sshpass` works with a brokered password there too. Closes #1181. ([PR #1205](https://github.com/paktek123/hadd/pull/1205))
* `hadd connect kube` accepts the reply of a Vault generic credential library,
  such as Vault's Kubernetes secrets engine, on a `kubernetes` target. It used
  to refuse the session ([#1210](https://github.com/paktek123/hadd/issues/1210)). ([PR #1224](https://github.com/paktek123/hadd/pull/1224))
* feat: the `policy_engine` block takes `allow_private_cidrs`, so the policy service can be on a loopback or private address the operator lists. Nothing is allowed by default, and metadata addresses stay refused. Closes #1226. ([PR #1231](https://github.com/paktek123/hadd/pull/1231))
* security: in SAML logins, which no API or CLI can set up yet, the confirmation page now asks for the code the client shows, so that somebody who learns a client's login link cannot sign that client in as themselves. The browser steps write audit events, and custom listener headers no longer weaken the pages' security headers. Refs #49. ([PR #1225](https://github.com/paktek123/hadd/pull/1225))
* Vault generic credential libraries have a new credential type, `bearer_token`,
  so an `http` target can inject a token that Vault issues. The `token` field of
  the response is used unless `token_attribute` names another. `ssh`,
  `postgres` and `mysql` targets refuse to inject it. Needs a database
  migration. Closes #1196. ([PR #1211](https://github.com/paktek123/hadd/pull/1211))
* ui: `ssh` targets can be created in the web UI, with their host key policy.
  The injected credentials warning now shows on an `ssh` target only when it has
  a policy, because a target without one connects without injection
  ([#1215](https://github.com/paktek123/hadd/issues/1215)). ([PR #1223](https://github.com/paktek123/hadd/pull/1223))
* fix: a plugin host that came back to a host set kept its old IP addresses and DNS names beside the new ones until the next sync, so a session could be sent to an address it no longer had. Closes #1212. ([PR #1213](https://github.com/paktek123/hadd/pull/1213))
* web UI: create, view and edit `http` targets, filter the target list by them and add their injected credentials. Closes #1192. ([PR #1201](https://github.com/paktek123/hadd/pull/1201))
* ui: `rdp` targets can be created in the web UI. Injected application
  credentials are not offered on them, because the server refuses them
  ([#1216](https://github.com/paktek123/hadd/issues/1216)). ([PR #1236](https://github.com/paktek123/hadd/pull/1236))
* security: the worker install commands and the desktop downloader refuse a release whose `SHA256SUMS` is not signed by a hadd release key. Refs #1035. ([PR #1056](https://github.com/paktek123/hadd/pull/1056))
* ui: create, view and edit `postgres` and `mysql` targets in the web UI, and
  give each one injected user name and password credential. Nothing can be
  brokered on them
  ([#1246](https://github.com/paktek123/hadd/issues/1246)). ([PR #1250](https://github.com/paktek123/hadd/pull/1250))
* fix: SCIM requests with an active token have their own rate limit, so
  requests without one cannot use it up and hold back provisioning or
  deactivation. Closes #1238. ([PR #1257](https://github.com/paktek123/hadd/pull/1257))
* `masking_rules` now apply to `http` targets: the worker masks response bodies
  and refuses what it can not scan. Such a target used to get no session when it
  was named in `required_for`
  ([#1251](https://github.com/paktek123/hadd/issues/1251)). ([PR #1259](https://github.com/paktek123/hadd/pull/1259))
* Adding a second injected application credential source to an `http`, `postgres` or `mysql` target is now refused; sessions on such a target were already refused ([#1269](https://github.com/paktek123/hadd/issues/1269)). ([PR #1270](https://github.com/paktek123/hadd/pull/1270))
* ui: muted and success text in the light theme are darker, so that they meet
  WCAG AA contrast on hover and pressed backgrounds, and the current page in the
  scope navigation has an accent bar. Refs #670. ([PR #1277](https://github.com/paktek123/hadd/pull/1277))
* The controller now calls a storage bucket's `endpoint_url` only if the operator lists it in the new `storage_bucket_allowed_endpoints` setting of the configuration file. With no list, every custom `endpoint_url` is refused; the default AWS endpoints still work. **If you have buckets for an S3-compatible store, list their addresses before you upgrade** ([#1266](https://github.com/paktek123/hadd/issues/1266)). ([PR #1268](https://github.com/paktek123/hadd/pull/1268))
* ui: stored guardrail rules can be listed, created, edited, disabled and
  deleted in the web UI ([#1221](https://github.com/paktek123/hadd/issues/1221)). ([PR #1274](https://github.com/paktek123/hadd/pull/1274))
* ui: the admin UI creates, shows, activates, makes primary and deletes SAML auth methods, and the admin UI and desktop client sign in with them, showing the code to type on the confirmation page. The API does not list or read SAML accounts, so a user's SAML accounts are shown by ID only and can be removed. Refs #1272. ([PR #1273](https://github.com/paktek123/hadd/pull/1273))
* The controller gives the storage bucket key of a recorded session only to the worker that the connection is authenticated as. A worker that reaches the controller through another worker gets no key. The controller now checks a worker certificate's key id against its own key ([#1242](https://github.com/paktek123/hadd/issues/1242)). ([PR #1276](https://github.com/paktek123/hadd/pull/1276))
* The controller signs a worker connection's server certificate with the cluster's roots only for a request that a registered worker's signature proves. Requests made while a worker is enrolling get certificates that nothing trusts, and requests that name a node id are refused. ([PR #1285](https://github.com/paktek123/hadd/pull/1285))
* `masking_rules` now apply to `postgres` and `mysql` targets. A masked
  connection takes text results only: binary results, prepared statements on
  `mysql`, `COPY ... TO STDOUT` and function calls are refused
  ([#1260](https://github.com/paktek123/hadd/issues/1260)). ([PR #1294](https://github.com/paktek123/hadd/pull/1294))
* security: a worker is no longer given the key of a storage bucket whose `endpoint_url` is not in the controller's `storage_bucket_allowed_endpoints`. Closes #1289. ([PR #1290](https://github.com/paktek123/hadd/pull/1290))
* fix: `database init`, `database migrate` and `hadd dev` no longer print the
  database password. Connection errors show the URL with the password replaced,
  or no URL if it cannot be read safely. A connection string the PostgreSQL
  driver cannot parse is now refused without repeating it. ([PR #1283](https://github.com/paktek123/hadd/pull/1283))
* Controller and worker listeners accept a worker connection only with a certificate issued for client use. ([PR #1287](https://github.com/paktek123/hadd/pull/1287))
* SCIM: an auth method with a provisioning source now admits only the users
  SCIM provisioned. This also applies to sources that already exist: people who
  were not provisioned, administrators included, can no longer sign in with that
  auth method until `hadd auth-methods update-scim-source
  -require-provisioned-users=false` turns it off. The command needs a grant that
  names `update-scim-source`. ([#1237](https://github.com/paktek123/hadd/issues/1237)) ([PR #1297](https://github.com/paktek123/hadd/pull/1297))
* **Upgrade note:** the controller checks that a worker's call comes from the worker it names. A worker behind another worker is refused until it and the workers in between are upgraded; upgrade controllers first. See docs/worker-identity.md. ([PR #1299](https://github.com/paktek123/hadd/pull/1299))
* SSH session recording: a session that must be recorded was always refused,
  because the worker did not know the injected credential to name in the
  recording, and it refused a storage bucket without a prefix. A finished
  recording could also never be uploaded. The settings are still not accepted
  on a target. ([PR #1306](https://github.com/paktek123/hadd/pull/1306))
* feat: a session recording record moves from `started` to `available` once the worker that recorded the session reports a verified upload. Controllers have to be upgraded before workers; a record whose upload is not reported stays `started`. ([#1307](https://github.com/paktek123/hadd/issues/1307)) ([PR #1311](https://github.com/paktek123/hadd/pull/1311))
* ui: keyboard users can move out of the code editor with Tab, which now moves
  focus instead of indenting, and out of the desktop session shell with
  Ctrl+Shift+Tab, as the shell tab says
  ([#670](https://github.com/paktek123/hadd/issues/670)). ([PR #1313](https://github.com/paktek123/hadd/pull/1313))
* security: the controller refuses a session recording registration or upload report that carries a field it does not know. ([#1307](https://github.com/paktek123/hadd/issues/1307)) ([PR #1318](https://github.com/paktek123/hadd/pull/1318))
* fix: on Windows, copying a selection in the desktop session shell with Ctrl+C
  no longer also sends Ctrl+C to the running command
  ([#1321](https://github.com/paktek123/hadd/issues/1321)). ([PR #1322](https://github.com/paktek123/hadd/pull/1322))
* security: the channel data and SSH requests of new SSH session recordings are encrypted with AES-256-GCM under the recording key, in the recording directory and in the storage bucket; a worker without that key does not record, and recordings made earlier are not changed (docs/ssh-session-recording.md). Refs #14. ([PR #1328](https://github.com/paktek123/hadd/pull/1328))
* fix: reading a session recording no longer fails its checksum when a JSON file of the recording is delivered in pieces that end just before its final newline. Refs #14. ([PR #1320](https://github.com/paktek123/hadd/pull/1320))
* ui: the web UI shows session recording for `ssh` targets: the enable form, storage buckets and the list of recordings. It does not offer what hadd does not serve (storage policies, the MinIO provider, role ARN credentials), and saving a target that stopped recording no longer sends its old storage bucket. There is no playback or download in the web UI yet. ([#670](https://github.com/paktek123/hadd/issues/670)) ([PR #1334](https://github.com/paktek123/hadd/pull/1334))
* ui: an OIDC or LDAP auth method has a SCIM tab to create, list and revoke
  tokens and to set whether only provisioned users can sign in, for users
  granted those actions
  ([#670](https://github.com/paktek123/hadd/issues/670)). ([PR #1333](https://github.com/paktek123/hadd/pull/1333))
* An `ssh` target that records sessions can require a moderator
  (`require_moderator`, `hadd targets update ssh -require-moderator true`): no
  connection is made unless a moderator is watching. A required moderator who is
  more than 5 seconds behind the session is dropped and no longer counts.
  ([#73](https://github.com/paktek123/hadd/issues/73)) ([PR #1339](https://github.com/paktek123/hadd/pull/1339))
* ui: require a moderator on an `ssh` target that records sessions, and see on the target that one is required ([#670](https://github.com/paktek123/hadd/issues/670)). ([PR #1344](https://github.com/paktek123/hadd/pull/1344))
* ui: an uploaded `ssh` session recording can be played in the web UI and downloaded as an asciicast file, with the `download` action on the recording. ([#670](https://github.com/paktek123/hadd/issues/670)) ([PR #1343](https://github.com/paktek123/hadd/pull/1343))
* Downloading the recording of an `rdp` session needs the new action `download-rdp`, which neither `actions=*` nor `download` includes. `rdp` recordings can not be downloaded yet; the grant is checked first (#39). ([PR #1348](https://github.com/paktek123/hadd/pull/1348))
* feat: the web UI manages SAML managed groups. You can set the groups attribute when you create a SAML auth method, and create, edit and delete its managed groups. Members are shown by ID. Refs #45, #670. ([PR #1347](https://github.com/paktek123/hadd/pull/1347))
* ui: a scope has a **Masking rules** screen to create, list, edit and delete
  stored masking rules
  ([#670](https://github.com/paktek123/hadd/issues/670)). ([PR #1349](https://github.com/paktek123/hadd/pull/1349))
* SCIM: the endpoint is checked by tests against RFC 7643 and 7644.
  It serves single `Schemas` and `ResourceTypes` documents, takes `attributes`
  and `excludedAttributes`, accepts names with their schema URN and group
  `PATCH` without a path (as Okta renames groups) or of `externalId`, and
  answers `invalidSyntax` and `noTarget` where the RFC asks for them. The
  `User` schema now says `userName` and `emails` are immutable.
  ([#42](https://github.com/paktek123/hadd/issues/42)) ([PR #1357](https://github.com/paktek123/hadd/pull/1357))
* ui: users of password accounts can set up and remove a second factor in the web UI, with the recovery codes shown once, and an administrator with the `reset-mfa` grant can reset one. ([#670](https://github.com/paktek123/hadd/issues/670)) ([PR #1353](https://github.com/paktek123/hadd/pull/1353))
* Session recordings show which masking rule sets their session was given, in
  the API, the Go SDK (`MaskingRuleSetHashes`) and
  `hadd session-recordings read`. An empty value means no rule set and no value
  means unknown.
  ([#1263](https://github.com/paktek123/hadd/issues/1263)) ([PR #1359](https://github.com/paktek123/hadd/pull/1359))
* ui: guardrail command reviews can be listed, read, approved and denied in the web UI, under **Command Reviews** in a project. ([#670](https://github.com/paktek123/hadd/issues/670), [#1222](https://github.com/paktek123/hadd/issues/1222)) ([PR #1370](https://github.com/paktek123/hadd/pull/1370))
* ui: the page of a session recording shows which masking rule sets its session
  was given, or that this is unknown.
  ([#1263](https://github.com/paktek123/hadd/issues/1263)) ([PR #1369](https://github.com/paktek123/hadd/pull/1369))
* Approvers can be told that a command waits for review: a `notifier`
  destination whose `events` name `review_requested` gets the review and project
  ids when a guardrail or analyzer rule holds a new command. The command is never
  sent, and there are no chat buttons for reviews
  ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1391](https://github.com/paktek123/hadd/pull/1391))
* An approved AI analyzer command that is rated `block` when it is run again is now refused, unless the approver passed `hadd guardrail-reviews approve -run-even-if-blocked` (Run even though it's blocked). One that cannot be rated still runs, now with a warning to the user and an `approved_unrated` event. Upgrade controllers and workers together, and run `hadd database migrate`. ([PR #1386](https://github.com/paktek123/hadd/pull/1386))
* ui: the guardrail rule screens of the web UI can create and edit `require_review` rules, and show the action of each rule. ([#670](https://github.com/paktek123/hadd/issues/670), [#1222](https://github.com/paktek123/hadd/issues/1222)) ([PR #1392](https://github.com/paktek123/hadd/pull/1392))
* The web UI's command review approval has a **Run even though it's blocked** box for reviews of AI analyzer rules, off by default. ([PR #1393](https://github.com/paktek123/hadd/pull/1393))
* ui: a project's Runbook Runs page lists runbook runs, and another user reads and approves or denies a pending one there (Refs #1220). ([PR #1390](https://github.com/paktek123/hadd/pull/1390))
* web UI: the target form sets `-mfa-max-age-seconds`, which makes authorizing a session need a recent second factor, on targets of every type (#1402). ([PR #1406](https://github.com/paktek123/hadd/pull/1406))
* ui: the sessions page offers **Watch** on a live `ssh` session, which shows the
  command that watches or moderates it.
  ([#1407](https://github.com/paktek123/hadd/issues/1407)) ([PR #1414](https://github.com/paktek123/hadd/pull/1414))
* web UI: each target card has Connect, which gives the `hadd connect` command to run, or Request access for a user who may not connect (#670). ([PR #1422](https://github.com/paktek123/hadd/pull/1422))
* controller: the zip that an `rdp` session recording downloads as now holds `player.html`, which plays the pictures in a web browser at the recorded speed or faster, once the zip is unpacked. There is no video file. Refs #39. ([PR #1416](https://github.com/paktek123/hadd/pull/1416))
* web UI: a project's navigation lists Targets, Sessions and Access Requests first and groups the other links under Admin (#670). ([PR #1428](https://github.com/paktek123/hadd/pull/1428))
* Guardrails: `deny` rules of the controller configuration now apply to the statements of `postgres` and `mysql` sessions. Upgrade the workers that serve those targets first. A rule with `all_targets = true` written for `ssh` commands applies to database statements too ([#1401](https://github.com/paktek123/hadd/issues/1401)). ([PR #1426](https://github.com/paktek123/hadd/pull/1426))
* ui: the page of an `rdp` session recording downloads it, for a user with
  `download-rdp`. `authorized_actions` of an `rdp` recording now lists
  `download-rdp` when the caller has it.
  ([#1423](https://github.com/paktek123/hadd/issues/1423)) ([PR #1425](https://github.com/paktek123/hadd/pull/1425))
* `hadd connect redis -- COMMAND` runs the command against the session: the
  address and port are now given to `redis-cli` before it, not after.
  ([#1375](https://github.com/paktek123/hadd/issues/1375)) ([PR #1412](https://github.com/paktek123/hadd/pull/1412))
* Guardrails: stored rules (API, `hadd guardrail-rules` and the web UI) can name `postgres` and `mysql` targets, to `deny` statements ([#1401](https://github.com/paktek123/hadd/issues/1401)). ([PR #1432](https://github.com/paktek123/hadd/pull/1432))
* web UI: Cmd or Ctrl K opens the target search from any page of a project, not only from the target list (#670).
- AI analyzer: the controller applies analyzer rules stored in its database, on top of the configured ones and never weaker than either, when the new controller setting `analyzer_api_rules` is on (off by default). While it is off, a target that a stored rule names gets no session. Nothing writes these rules yet; the API, SDK, CLI and web UI follow (#252). Adds migration 173. ([PR #1434](https://github.com/paktek123/hadd/pull/1434))
* web UI: create, view and edit `mongodb` targets and add their injected user name and password credential. Refs #1378. ([PR #1431](https://github.com/paktek123/hadd/pull/1431))
* runbooks: How a run ended is recorded: the worker reports it when the run's connection ends, and a `runbook.run_finished` audit event holds `success`, `failure`, `unknown` or `not_run`. Run `hadd database migrate` and upgrade the workers (Refs #1218). ([PR #1418](https://github.com/paktek123/hadd/pull/1418))

### Internal

* Storage buckets: the controller can now create a bucket and store its secret encrypted. The storage bucket API still answers that it is not implemented. Part of #1183. ([PR #1204](https://github.com/paktek123/hadd/pull/1204))
* RDP worker library: the handshake now passes the server's Connect Response to the client and returns the channels the relay allows, and the FreeRDP test in CI joins the two legs with the relay. Nothing calls it yet (Refs #37). ([PR #1230](https://github.com/paktek123/hadd/pull/1230))
* Storage buckets: the controller can now list, update and delete buckets. A bucket that a target or a session recording uses can not be deleted. The storage bucket API still answers that it is not implemented. Part of #1183. ([PR #1219](https://github.com/paktek123/hadd/pull/1219))
* test: an end to end test runs the README's CLI features against a local controller and worker, and `readme-e2e` runs it in CI (#1127). ([PR #1136](https://github.com/paktek123/hadd/pull/1136))
* docs: `docs/policy-engine.md` shows how to run the policy engine with Open Policy Agent and gives five example policies, which `readme-e2e` runs on a real OPA (#1127). ([PR #1136](https://github.com/paktek123/hadd/pull/1136))
* Guardrails: sessions now enforce stored guardrail rules alongside the
  configured ones. Nothing can create a stored rule yet. ([PR #1233](https://github.com/paktek123/hadd/pull/1233))
* test: `TestSpeedyOrphanedConnectionCleanup` logs the cleanup job's runs, the workers' last reports and the connections when it fails, to find the cause of its timeout (#1138). ([PR #1206](https://github.com/paktek123/hadd/pull/1206))
* Workers now copy the terminal output of recorded ssh sessions to a bounded
  in-memory broadcaster, ready for live observation (part of #72). Nobody can
  watch a session yet: the worker serves no observer endpoint. ([PR #1208](https://github.com/paktek123/hadd/pull/1208))
* feat: the controller builds the session input of postgres and mysql sessions, with the injected credential encrypted to the worker, from the target's TLS trust as it was when the session was authorized (#30). Nothing can create these targets yet. ([PR #1229](https://github.com/paktek123/hadd/pull/1229))
* test: the check of what anonymous users can be granted covers the SCIM token
  actions. ([PR #1239](https://github.com/paktek123/hadd/pull/1239))
* Workers have an observer endpoint, `/v1/observe` on the proxy listener, with
  its own TLS protocol name and no client certificate. It stays off until the
  controller can issue observer tokens, so nobody can watch a session yet. The
  session proxy now refuses connections without a client certificate itself.
  Part of #72. ([PR #1240](https://github.com/paktek123/hadd/pull/1240))
* Runbooks: a definition can name a `runbook_repository` from the controller
  configuration (`-repository`, or the field in the web UI). The controller then
  fetches the pinned script, checks it and records its SHA-256. Running runbooks
  is still not supported. ([PR #1227](https://github.com/paktek123/hadd/pull/1227))
* Docs: [storage buckets](docs/storage-buckets.md). The controller connects to whatever `endpoint_url` the caller of the storage bucket API gives, and that address is not restricted. ([#1183](https://github.com/paktek123/hadd/issues/1183)) ([PR #1241](https://github.com/paktek123/hadd/pull/1241))
* SAML auth method storage can change the state of a method and records versions, update times and deletions (migration 142). No API or CLI uses it yet. Refs #49. ([PR #1234](https://github.com/paktek123/hadd/pull/1234))
* feat: the controller builds the session input of rdp sessions that inject a credential, encrypted to the worker, from the target's TLS trust as it was when the session was authorized (#37). Nothing can create such a target yet, and brokered rdp sessions are relayed as before. ([PR #1249](https://github.com/paktek123/hadd/pull/1249))
* Docs: storage buckets now say that a refused create or update can lose a key that the plugin had already rotated, and which changes make the controller call the store. ([#1183](https://github.com/paktek123/hadd/issues/1183)) ([PR #1245](https://github.com/paktek123/hadd/pull/1245))
* Live sessions: `POST /v1/sessions/{id}:observe` now gives a user with the
  `observe` grant action a token for the worker that serves the session, and
  workers confirm it with the controller every 15 seconds. The watched user sees
  a notice before any output reaches an observer, observations are audited, and
  refused attempts are limited. Only recorded sessions can be observed, and ssh
  targets do not accept recording yet, so no session can be observed in a
  deployment for now. New database migration
  ([#72](https://github.com/paktek123/hadd/issues/72)). ([PR #1243](https://github.com/paktek123/hadd/pull/1243))
* AI analyzer: a refused shell, subsystem or malformed exec request is now recorded, and every `statement_analyzed` event names the principal, rule and rule set hash. Closes #1252. ([PR #1258](https://github.com/paktek123/hadd/pull/1258))
* A `runbook_repository` block now needs a `ref`, a branch or tag, and a
  runbook is only verified when its pinned commit is in the history of that
  ref, so commits that were never merged are refused. The server has to allow
  partial clone filters. ([PR #1248](https://github.com/paktek123/hadd/pull/1248))
* feat: the worker has a handler for rdp sessions with an injected credential: it signs in to the server with NLA over verified TLS and relays without the redirection channels (#37). Nothing can create such a target yet. ([PR #1265](https://github.com/paktek123/hadd/pull/1265))
* A worker can now be given the storage bucket key of a recorded session: it must hold all of the session's connections and match the bucket's `worker_filter`, and no report may say that the bucket can not be written. Before, the controller waited for a bucket report that no worker sends, so no recorded session could start ([#1242](https://github.com/paktek123/hadd/issues/1242)). ([PR #1267](https://github.com/paktek123/hadd/pull/1267))
* Moderated sessions, first part: `POST /v1/sessions/{id}:moderate` lets a user
  with the `moderate` grant action watch a live session as its moderator, and
  such a user can cancel it without the `cancel` action, never their own. Both
  need a recorded session, so neither works in a deployment until ssh targets
  accept recording. Targets can not require a moderator yet. New database
  migration ([#73](https://github.com/paktek123/hadd/issues/73)). ([PR #1264](https://github.com/paktek123/hadd/pull/1264))
* deploy: add a Docker Compose file in `deploy/compose/` that runs a controller, a worker and PostgreSQL from an image built from the checkout. A script generates the keys, database password and a local TLS certificate; nothing has a default secret, and the ports listen on `127.0.0.1` unless `HADD_BIND_ADDR` is set. See [docs/docker-compose.md](docs/docker-compose.md). Refs #1256. ([PR #1278](https://github.com/paktek123/hadd/pull/1278))
* Tests: authorizing a session on an `ssh` target with a Vault SSH certificate credential library as the injected source is now tested against a real Vault (#8). ([PR #1280](https://github.com/paktek123/hadd/pull/1280))
* Storage for reviews of commands matched by `require_review` guardrail rules
  (migration 149). Nothing uses it yet: `require_review` is still refused. ([PR #1275](https://github.com/paktek123/hadd/pull/1275))
* worker: the ssh handler can enforce a runbook run session: one session channel and one approved script with its `RB_` parameters, with no client input or other requests reaching the target. No controller sends such a session yet, so runbooks still cannot be run (Refs #1218). ([PR #1279](https://github.com/paktek123/hadd/pull/1279))
* The controller and workers can now require an attached moderator for a
  session: no connection is made until one is watching, and connections end when
  the last one leaves. No API sets this requirement yet
  ([#73](https://github.com/paktek123/hadd/issues/73)). ([PR #1284](https://github.com/paktek123/hadd/pull/1284))
* controller: the controller can answer a worker that asks whether a command a `require_review` guardrail rule matched is approved, recording a pending review when it is not. No worker asks yet and `require_review` rules are still refused (Refs #1222). ([PR #1288](https://github.com/paktek123/hadd/pull/1288))
* Worker connections are tracked by their key, not by the worker id the worker states. The controller decides by key which downstream connections stay open, and says which worker a key belongs to, so a connection survives credential rotation. Upgrade the controller before workers that have downstream workers. ([PR #1286](https://github.com/paktek123/hadd/pull/1286))
* controller: add the code that checks an approved runbook run again and builds its encrypted ssh session input. Nothing calls it yet, so runbooks still cannot be run (Refs #1218). ([PR #1296](https://github.com/paktek123/hadd/pull/1296))
* A connection of a session that requires a moderator now waits for one instead
  of being refused. Such a session carries only what the moderator is shown:
  commands without a terminal, file transfers, forwarding and session types that
  can not be observed are refused. No API sets the requirement yet
  ([#73](https://github.com/paktek123/hadd/issues/73)). ([PR #1300](https://github.com/paktek123/hadd/pull/1300))
* Tightened when a moderator counts as attached to a session
  ([#73](https://github.com/paktek123/hadd/issues/73)). ([PR #1301](https://github.com/paktek123/hadd/pull/1301))
* test: fixed a timing failure in the test of what session observers see. ([PR #1308](https://github.com/paktek123/hadd/pull/1308))
* A connection of a session that requires a moderator is checked before it is
  held ([#73](https://github.com/paktek123/hadd/issues/73)). ([PR #1309](https://github.com/paktek123/hadd/pull/1309))
* An RDP recording protocol and a capture point in the RDP relay, which records a packet before passing it on and ends the connection if it cannot. Nothing uses them yet: session recording is still refused on `rdp` targets ([#1312](https://github.com/paktek123/hadd/issues/1312)). ([PR #1314](https://github.com/paktek123/hadd/pull/1314))
* worker: the ssh handler can ask the controller whether a command a `require_review` guardrail rule matched is approved, and runs it only then. The check is answered once and only while recent. `require_review` rules are still refused (Refs #1222). ([PR #1315](https://github.com/paktek123/hadd/pull/1315))
* guardrails: with an allow list, a command outside it is blocked also when a `require_review` rule matches it (Refs #1222). ([PR #1316](https://github.com/paktek123/hadd/pull/1316))
* Encrypted recording of RDP packets: a recorder that writes the packets of an rdp connection into a BSR recording with their bytes encrypted with AES-256-GCM, under a key derived from the recording's KMS wrapped key. The worker does not use it yet and rdp targets still refuse the session recording settings (#38). ([PR #1319](https://github.com/paktek123/hadd/pull/1319))
* deploy: add Kubernetes manifests in `deploy/kubernetes/` for a controller and a worker, with database init and migration Jobs. They use an existing PostgreSQL database and Secrets that you create; a script generates the keys. See [docs/kubernetes-deploy.md](docs/kubernetes-deploy.md). Refs #1256. ([PR #1292](https://github.com/paktek123/hadd/pull/1292))
* CI connects `psql` and `mysql` to real PostgreSQL and MySQL containers through sessions with an injected password ([#31](https://github.com/paktek123/hadd/issues/31), [#33](https://github.com/paktek123/hadd/issues/33)). ([PR #1293](https://github.com/paktek123/hadd/pull/1293))
* ci: the Go test job allows 500 database connections, so parallel tests no longer fail with "too many clients already". Refs #1303. ([PR #1304](https://github.com/paktek123/hadd/pull/1304))
* Masking: the controller adds stored masking rules to the rule sets of a
  session. They only add redactions, and a session is refused if they cannot be
  read or applied. There is no API or CLI to create them yet. Adds a database
  migration. ([Issue #1261](https://github.com/paktek123/hadd/issues/1261)) ([PR #1298](https://github.com/paktek123/hadd/pull/1298))
* Docs: the database targets page no longer says that masking does not apply to `postgres` and `mysql` sessions; only command guardrails do not. ([PR #1325](https://github.com/paktek123/hadd/pull/1325))
* deploy: add a Helm chart in `deploy/helm/hadd` for a controller and a worker. It requires an existing PostgreSQL database and Secrets that you create, and it takes no secret values. See [docs/kubernetes-helm.md](docs/kubernetes-helm.md). Refs #1256. ([PR #1327](https://github.com/paktek123/hadd/pull/1327))
* kms: add encrypted storage for the parameter values of a requested runbook run, with key rewrapping. Nothing stores a value yet and runbooks still cannot be run (Refs #1218). ([PR #1302](https://github.com/paktek123/hadd/pull/1302))
* guardrails: a command review check is answered once across all controllers, a runbook run is not released by a review, and the block limit is checked again after a review check. `require_review` rules are still refused (Refs #1222). ([PR #1317](https://github.com/paktek123/hadd/pull/1317))
* runbooks: the controller deletes the stored parameter values of lapsed approvals, and the parameter store refuses variation selectors and more than 64 parameters. Nothing stores a value yet and runbooks still cannot be run (Refs #1218). ([PR #1329](https://github.com/paktek123/hadd/pull/1329))
* Docs: the SSH session recording page now says that masking covers what the
  target sends back, not what the user types or sends. ([PR #1331](https://github.com/paktek123/hadd/pull/1331))
* ci: deploy the Kubernetes manifests and the Helm chart to a kind cluster, open a session, upgrade and open one again. Refs #1256. ([PR #1332](https://github.com/paktek123/hadd/pull/1332))
* Session recording records can be of rdp targets as well as ssh targets (migration 157), and a recording names a username, password and domain credential. Nothing records an rdp session yet, and rdp targets still refuse the session recording settings (#38). ([PR #1323](https://github.com/paktek123/hadd/pull/1323))
* Guardrails: add the encrypted, masked store of the command an approver of a `require_review` review is shown. Nothing stores a command yet, and `require_review` is still refused ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1324](https://github.com/paktek123/hadd/pull/1324))
* Guardrails: a review check now keeps the command of a pending review, encrypted and masked, for an approver to be shown, and lapsed commands are deleted. No API shows it yet and `require_review` is still refused ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1337](https://github.com/paktek123/hadd/pull/1337))
* Guardrails: add the access rules for command reviews: only reviewers of the target's project see them, nobody decides their own, and a review whose command is missing or partly masked cannot be approved. No API uses them and `require_review` is still refused ([#1222](https://github.com/paktek123/hadd/issues/1222)). ([PR #1340](https://github.com/paktek123/hadd/pull/1340))
* runbooks: add the access rules for a requested run, so that only the requester and deciders can see its parameter values, each once and audited, and nobody can decide their own run. Adds a database migration. No API uses them and runbooks still cannot be run (Refs #1218). ([PR #1330](https://github.com/paktek123/hadd/pull/1330))
* Workers can record an rdp session that requires it: an encrypted recording of the packets, refused before the server is reached when it can not be started, and ended when a packet can not be written. Such a session is sent as its own message, so a worker that can not record refuses it. The controller does not send it yet and rdp targets still refuse the session recording settings (#38). ([PR #1338](https://github.com/paktek123/hadd/pull/1338))
* Masking: the database now keeps, for each session recording, the hash of
  every masking rule set its session was given, or that it was given none. The
  built-in detectors of recordings apply in either case. The API does not show
  it yet. Adds a database migration.
  (Refs [#1263](https://github.com/paktek123/hadd/issues/1263)) ([PR #1326](https://github.com/paktek123/hadd/pull/1326))
* An rdp session recording that a packet could not be written to is marked incomplete, so it is not uploaded as a whole one (#38). ([PR #1341](https://github.com/paktek123/hadd/pull/1341))
* RDP recordings are now encrypted the same way as SSH session recordings (chunk files marked AES-256-GCM, opened with the recording's key), replacing the RDP-only scheme. Nothing outside tests has recorded an rdp session, so there is no old recording to read. rdp targets still refuse the session recording settings (#38). ([PR #1342](https://github.com/paktek123/hadd/pull/1342))
* deploy: the Helm chart now carries the hadd version, set in a release by `scripts/sync-chart-version.sh`, and the docs say what CI runs on kind. Refs #1256. ([PR #1354](https://github.com/paktek123/hadd/pull/1354))
* docs: a page on multi-factor authentication for password accounts: enrolment, login, recovery codes, lockout, removal and reset (docs/mfa.md). Refs #53. ([PR #1356](https://github.com/paktek123/hadd/pull/1356))
* worker: on a recorded `rdp` connection the client is made to offer no drawing orders, bulk compression, surface commands or lossy bitmaps, and a server that sends compressed data, drawing orders, surface commands or another graphics update all the same is disconnected, so that the recording can be played back (#39). The bitmap data itself is not checked. ([PR #1352](https://github.com/paktek123/hadd/pull/1352))
* runbooks: Add `internal/runbook/runrequest`, which takes a run from request to approval and start on one ssh session: it works out what was approved again from the stored values and the current definition and script, keeps only a keyed hash of it, and uses an approval up once. Migration 165 records the runbook and session of a run; a session carries at most one. No API uses it yet, so runbooks still cannot be run (Refs #1218). ([PR #1360](https://github.com/paktek123/hadd/pull/1360))
* Test helper: a test worker added with `AddClusterWorkerMember` now reports at the same interval as the worker it joins, so `TestMultiControllerMultiWorkerConnections` no longer times out waiting for a 10 second report to reach each controller (#1363). ([PR #1364](https://github.com/paktek123/hadd/pull/1364))
* Add decoders for uncompressed, Interleaved RLE and RDP 6.0 planar RDP bitmaps, written from Microsoft's Open Specifications, for playing `rdp` recordings back (#39). Nothing uses them yet. ([PR #1355](https://github.com/paktek123/hadd/pull/1355))
* runbooks: A worker asking to authorize a connection of an ssh session with a runbook run now gets that run, encrypted to it, or a refusal; it never gets an ordinary session. The run must be approved and unchanged, happens once, needs audit events on and a target with a host key policy or injected credential, and its start and refusals are audited. No API can request a run yet, so runbooks still cannot be run (Refs #1218). ([PR #1365](https://github.com/paktek123/hadd/pull/1365))
* Docs: `docs/mfa.md` and the README now say a second factor can be set up, removed and reset in the web UI (#53). ([PR #1367](https://github.com/paktek123/hadd/pull/1367))
* Add the sandbox that the rdp bitmap decoders run in (WebAssembly, with `wazero`, a new dependency). `scripts/build.sh` now builds the decoder into the binary first, and `make rdp-decoder` builds it alone. Nothing uses it yet (#39). ([PR #1383](https://github.com/paktek123/hadd/pull/1383))
* A worker relay for Redis sessions: it signs in over verified TLS with an
  injected password, passes only listed commands, refuses scripts and
  administrative commands and audits each command without its arguments. No
  target type accepts Redis yet.
  ([#1374](https://github.com/paktek123/hadd/issues/1374)) ([PR #1380](https://github.com/paktek123/hadd/pull/1380))
* release: a release now also publishes a container image, `ghcr.io/paktek123/hadd:<version>`, for `linux/amd64` and `linux/arm64`, built from the release's signed binaries. It ships no configuration file. See [docs/release-process.md](docs/release-process.md). Refs #1256. ([PR #1373](https://github.com/paktek123/hadd/pull/1373))
* docs: a proposed design for Kubernetes request audit and session recording, in [docs/rfc/kubernetes-recording.md](docs/rfc/kubernetes-recording.md). Nothing is built yet. Refs #1379, #1350. ([PR #1387](https://github.com/paktek123/hadd/pull/1387))
* database targets: add the design and worker relay for MongoDB (`docs/rfc/mongodb-targets.md`): it signs in with an injected SCRAM-SHA-256 credential over verified TLS, passes on an allow-list of commands and writes an audit record for each. There is no `mongodb` target type yet, so nothing uses it ([#1376](https://github.com/paktek123/hadd/issues/1376)). ([PR #1385](https://github.com/paktek123/hadd/pull/1385))
* Docs: the README work in progress list no longer has duplicated or finished items, and the README mentions step-up MFA on targets (#53). ([PR #1384](https://github.com/paktek123/hadd/pull/1384))
* feat: design of SQL Server targets and the worker relay that signs in with an injected password and records each command ([docs/rfc/mssql-targets.md](docs/rfc/mssql-targets.md)). No target type accepts SQL Server yet. Refs #28, #1371. ([PR #1382](https://github.com/paktek123/hadd/pull/1382))
* Fix a build failure: the Redis and MongoDB query audit records declared the
  same names. ([PR #1400](https://github.com/paktek123/hadd/pull/1400))
* docs: an accepted design for watching a live session from the web UI
  ([docs/rfc/live-sessions-web-ui.md](docs/rfc/live-sessions-web-ui.md)).
  Nothing is built yet. Refs #70. ([PR #1405](https://github.com/paktek123/hadd/pull/1405))
* docs: proposed design for moderating a live session from the web UI ([docs/rfc/live-sessions-web-moderation.md](docs/rfc/live-sessions-web-moderation.md)); nothing is built yet ([#1411](https://github.com/paktek123/hadd/issues/1411)). ([PR #1421](https://github.com/paktek123/hadd/pull/1421))
* docs: design for guardrails on database sessions ([docs/rfc/database-guardrails.md](docs/rfc/database-guardrails.md)); nothing is built yet ([#1401](https://github.com/paktek123/hadd/issues/1401)). ([PR #1404](https://github.com/paktek123/hadd/pull/1404))
* live sessions: the terminal output filter of `hadd sessions watch` moved to `internal/termfilter`, so that the worker can use it too; no change of behaviour ([#1408](https://github.com/paktek123/hadd/issues/1408)). ([PR #1415](https://github.com/paktek123/hadd/pull/1415))
* worker: the handler for watching a live session from a web browser. It is not
  served yet: no listener or setting turns it on.
  ([#1409](https://github.com/paktek123/hadd/issues/1409)) ([PR #1427](https://github.com/paktek123/hadd/pull/1427))
* docs: the design for moderating a live session from the web UI is accepted; nothing is built yet ([#1411](https://github.com/paktek123/hadd/issues/1411)). ([PR #1435](https://github.com/paktek123/hadd/pull/1435))
* ui: the test of the session recordings time filter no longer fails at random. It dated one recording with a random past date, which could fall inside the last 3 days. ([#1429](https://github.com/paktek123/hadd/issues/1429)) ([PR #1430](https://github.com/paktek123/hadd/pull/1430))
* worker: an opt-in `browser_observer` listener on which web browsers can watch
  a live session, and `web_addresses` in the response of `:observe`. The web UI
  page that uses it is not built yet. Run the database migration.
  ([#1409](https://github.com/paktek123/hadd/issues/1409)) ([PR #1433](https://github.com/paktek123/hadd/pull/1433))
  ([#1409](https://github.com/paktek123/hadd/issues/1409))
* runbooks: How a run ended is recorded: the worker reports it when the run's connection ends, and a `runbook.run_finished` audit event holds `success`, `failure`, `unknown` or `not_run`. Run `hadd database migrate` and upgrade the workers (Refs #1218).
* feat: `mssql` targets. The worker signs in to SQL Server with an injected user name and password and writes an audit record for each command (migration 175). SQL text is not filtered: user switching is bounded by the permissions of the injected login. See [docs/database-targets.md](docs/database-targets.md). Not yet tried against a real SQL Server. Closes #1372.
* docs: a proposed design for WebAuthn security keys and passkeys as a second factor (`docs/rfc/webauthn.md`). Nothing is implemented. (#1446)
* web UI: create, view and edit `mssql` targets and add their injected user name and password credential. Refs #1378.
* `kubernetes` targets can inject a client certificate and key, from a `json`
  credential or a Vault generic library that returns `client-certificate-data`
  and `client-key-data`. Upgrade workers with the controllers: an older worker
  refuses such a session.
  ([#1439](https://github.com/paktek123/hadd/issues/1439))
* worker: `postgres` and `mysql` statements that match a `require_review` rule with `all_targets = true` are now held until a second user approves them (`hadd guardrail-reviews`) instead of always being refused. Only a plain query of at most 8 KiB can be approved; prepared statements and parameters are refused. Rules that name a database target with `require_review` are still not accepted. (#1440)
* feat: guardrail `deny` rules from the controller configuration apply to `redis` sessions: each command is matched as its name and quoted arguments before it is sent. A rule with `all_targets = true` now applies to Redis commands, where those sessions were refused before. A `require_review` rule that names a `redis` target stops the controller from starting. Upgrade the workers first. Stored rules, `hadd guardrail-rules` and the web UI do not take `redis` targets. See [docs/masking-and-guardrails.md](docs/masking-and-guardrails.md#guardrails-on-redis) (Refs #1443).
* worker: add the recorder of `kubectl exec` and `attach` streams with masked terminal output (`internal/bsr/kube`). Nothing uses it yet, and `enable_session_recording` is still refused on `kubernetes` targets. (Refs #1396)
* worker: every request of a `kubernetes` session with an injected credential is audited (verb, resource, namespace, name, status and byte counts, never headers, bodies, query values or commands). Such a session is now refused when audit events are disabled, and ended when an event cannot be written (docs/kubernetes-targets.md). (#1395)

## 0.23.0 (2026/12/29)

### Major changes

* feat: `hadd connect mssql` authorizes a session and starts `sqlcmd` against it. A brokered password is passed in `SQLCMDPASSWORD`, never on the command line. ([issue #799](https://github.com/paktek123/hadd/issues/799))
* feat: `hadd connect clickhouse` authorizes a session and starts `clickhouse-client` against it. A brokered password is passed in `CLICKHOUSE_PASSWORD`, never on the command line. ([issue #800](https://github.com/paktek123/hadd/issues/800))
* kubernetes targets accept the `ca_certificate` and `tls_server_name` attributes on create and update, which a target needs before anyone can connect to it. Refs #406.
* host catalogs: a new `awsrds` host plugin lists AWS RDS instances and clusters, filtered by engine and tags. It assumes an IAM role, with an external id derived from the project that the role's trust policy must require, or uses static keys stored as plugin secrets, and calls only `rds:DescribeDBInstances` and `rds:DescribeDBClusters`. Controllers and workers run it with the other host plugins, so builds contain one more plugin binary. See `docs/aws-rds-host-plugin.md`. Refs #59.
* feat: release binaries include the web UI, built from `hadd-ui/`. Until now they had none. Refs #670.
* host catalogs: new `oci` and `alicloud` host plugins list running OCI Compute and Alibaba Cloud ECS instances, filtered by tags. Each catalog uses its own API signing key or access key, stored as plugin secrets; Alibaba Cloud can also assume a role with an external id derived from the project. Controllers and workers run them with the other host plugins, so builds contain two more plugin binaries. Alibaba Cloud uses `github.com/aliyun/alibaba-cloud-sdk-go`, replacing the SDK added earlier. See `docs/oci-and-alicloud-host-plugins.md`. Refs #871, #985.
* A `kubernetes` host plugin keeps a host catalog in step with the Services or Pods of a cluster that match a label selector. Private API server addresses are refused unless the operator names their range in the controller setting `kubernetes_discovery_allowed_cidrs`. See docs/kubernetes-host-plugin.md.
* Approvers can approve or deny access requests from Microsoft Teams with a `chat_callback` block in the controller configuration (docs/notifier.md). Slack is not supported yet. (#90)
* `ssh` targets accept an injected application credential (username and password, SSH private key, or Vault SSH certificate) once they have a host key policy (`host_key_policy_keys`, `host_key_policy_cas`, now accepted by the API). See [SSH credential injection](docs/ssh-credential-injection.md).
* feat: the controller configuration accepts `masking_rules` and `guardrail_rules`, which mask output and refuse commands on `ssh` sessions with injected credentials. Targets named by `required_for` get no other sessions, and none through a worker without rule set support. See [docs/masking-and-guardrails.md](docs/masking-and-guardrails.md). Closes #411.
* targets: `http` targets can be created, read and updated through the API, the Go SDK and the CLI (`hadd targets create http`). A session keeps the upstream scheme, CA bundle, server name and credential injection the target had when the session was authorized. Refused connections are logged with their reason. `thttp` ids are accepted by target aliases, access requests, runbook selectors and `-target`, and target aliases also accept `tkube` ids. Refs #67.

### Minor changes and bug fixes

* fix: a UDP syslog sink whose collector name resolves to several addresses tries the next one when the first cannot be reached, such as an IPv6 address on an IPv4-only controller, instead of dropping every event. Refs #54.
* security: a sink with two `http`, `syslog` or `otlp` blocks, or two otlp `headers` blocks, is refused at load. Before, the blocks were silently merged, so one destination got no events and the other block's settings applied to the one kept. Refs #54.
* security: `hadd connect` and the `hadd targets` commands refuse an argument that follows the flags. Before, it was silently ignored together with every flag after it, so `hadd targets delete -id <id> prod-db` deleted `<id>`. Refs #671.
* security: a guardrail `prefix` rule written with leading space, such as `" rm"`, now blocks the command. Before, it was accepted and never matched. Refs #88.
* fix: an ssh target host key policy that the worker would always refuse, with one key both pinned and a host CA or more than 16 entries across the two lists, is now refused when set. Refs #362.
* fix: the grant `type=access-request;actions=create,list`, the usual form for collection actions, now allows creating and listing access requests. Before, only the `ids=*` form did. Refs #3.
* fix: with an IPv6 `controller_address`, the notification email `Message-ID` is now well formed. Refs #90.
* docs: the runbooks page states that only the API has a recursive list; the CLI has no `-recursive` flag. Refs #89.
* fix: a connection refused because the session cannot be looked up or no route to the egress worker is found no longer counts against the session's connection limit. Refs #1.
* fix: `hadd targets update` describes the kubernetes subcommand as updating a target, not creating one. Refs #22.
* fix: `hadd session-recordings read` shows the end time in its own `End Time` row instead of overwriting `Updated Time` with it. Refs #14.
* docs: the event sinks page says which count includes entries that never reached the queue. Refs #54.
* fix: `hadd targets` help describes the `ssh` and `rdp` update subcommands as updates, and no longer calls these target types "HCP only". Refs #1.
* fix: `hadd connect <alias>` works when `HADD_CONNECT_TARGET_SCOPE_ID` or `HADD_CONNECT_TARGET_SCOPE_NAME` is exported, and a scope flag typed next to an alias is refused. Refs #671.
* fix: `hadd targets authorize-session` with an alias or `-id` no longer fails when `HADD_SCOPE_ID` or `HADD_SCOPE_NAME` is exported. Refs #671.
* fix: `hadd connect kube` keeps the `tls-server-name` of a brokered kubeconfig instead of replacing it with the endpoint host; `-host` still wins. Refs #26.
* fix: `hadd connect kube` accepts a token from a Vault KV version 2 secret and from the Vault Kubernetes secrets engine (`service_account_token`), which it refused as an unsupported credential shape. Refs #26.
* security: a secret split by terminal colour codes, as `grep --color` prints it, is now masked, and a two byte escape sequence before a secret no longer hides it. Refs #87.
* feat: the audit event of an API request made with a target alias records `alias_id` and `alias_value` next to the resolved target id. Refs #671.
* feat: the `http` event sink takes `format = "datadog"` and sends to the Datadog logs intake with the API key in `DD-API-KEY`. Refs #54.
* feat: masking has `github_token` and `slack_token` detectors, and recorded sessions apply both with the other built-in detectors. Refs #87.
* feat: `access_requests` takes `default_ttl`, the duration of an access request that names none. It may not exceed `max_ttl`. Refs #3.
* feat: revoking an access request sends a `revoked` notification to the configured destinations. A destination with an `events` list receives it only if the list names `revoked`. Refs #90, #3.
* docs: the target alias page lists which commands take an alias. Refs #671.
* docs: the notifier page states that invalid notifier settings stop the controller from starting and that an enabled `access_requests` block is required. Refs #90.
* security: the outbound guard for notifiers, event sinks and the policy engine now blocks the Azure platform address `168.63.129.16` and the 6to4 relay range `192.88.99.0/24` unless allow-listed. Refs #90.
* fix: the recording export library chooses asciicast for a real shell recording, whose channel type is `session`, instead of always writing the raw log. Refs #14.
* Access requests: `access-requests approve -duration-seconds` (API field
  `duration_seconds`) grants access for less time than was requested. A longer
  value is refused.
* Access requests: `access-requests list -recursive` lists the requests of
  every project under an organisation or `global` in which the caller holds the
  list grant.
* fix: an `access_requests` `max_ttl` below one second is refused at load. Before, the controller started and then refused every request. Refs #3.
* feat: the `http` and `otlp` event sinks take `ca_file`, a PEM file with the certificate authorities to trust for the collector, as `syslog` already does. Refs #54.
* security: `hadd connect kube` verifies a kubernetes target with the CA certificate and TLS server name stored on the target, carried in the session authorization. It refuses a session without both, and `-host` cannot replace the name. Refs #406, #26.
* Access requests: `access_requests { pending_ttl = "1h" }` sets how long a
  request may wait for a decision before it expires. The default stays 24h; a
  value that is zero, negative, unparsable or above 7 days stops startup.
* feat: `hadd access-requests create` takes `-target` with a target id or alias. An alias is resolved to the id on the client, and only the id is sent. Refs #671.
* `hadd connect kube` has a `-namespace` flag that sets the default namespace of the Kubernetes client. An invalid name is refused. Refs #22.
* masking: a rule can select a `us_ssn` detector for US Social Security numbers. Masking rules are not configurable yet. Refs #87.
* security: `hadd connect postgres` escapes `:` and `\` in a brokered password, which used to break the login, and refuses a password with a line break or NUL, which would have added entries to the password file. ([issue #795](https://github.com/paktek123/hadd/issues/795))
* security: `hadd connect mysql` quotes and escapes a brokered password in the option file, so `#` and backslashes no longer change it, and refuses a password with a line break or NUL, which would have added options to the file. ([issue #796](https://github.com/paktek123/hadd/issues/796))
* security: `hadd connect cassandra` refuses a brokered password with a line break, NUL or outer white space, which the `cqlsh` credentials file would have split into more lines or changed. ([issue #797](https://github.com/paktek123/hadd/issues/797))
* security: closing the terminal of `hadd connect ssh`, `postgres`, `mysql` or `cassandra` no longer leaves the temporary file that holds a brokered password or private key. Only `connect kube` handled this before. ([issue #798](https://github.com/paktek123/hadd/issues/798))
* event sinks: OTLP log records of `error` events have severity `ERROR` instead of `INFO`, and records carry `severityNumber` so collectors can filter on it.
* docs: RFC for `postgres` and `mysql` protocol targets with credential injection and query audit (`docs/rfc/database-targets.md`). Design only; neither target type exists yet. Refs #29.
* docs: RFC for RDP credential injection and session recording (`docs/rfc/rdp-injection-recording.md`). Design only; nothing changes for `rdp` targets yet. Refs #35.
* event sinks: the `syslog` block accepts `server_name` (TLS only), the name verified in the collector certificate, for collectors reached by address. Certificate verification stays on.
* event sinks: syslog messages carry the event type as MSGID and a severity that follows it (`error` for error events, `notice` for audit events) instead of `info` and `event` for everything. Non-JSON formats are unchanged.
* event sinks: the `otlp` block accepts `allow_private_cidrs`, as `http` and `syslog` already do, so a collector on a private network can be used. Private destinations are still refused by default and wildcard prefixes are rejected.
* docs: an RFC proposes the `http` target type: a local listener, a worker reverse proxy with verified upstream TLS, credential injection and per request audit events. Refs #66.
* docs: an RFC proposes live session observation and moderated sessions: the stream path, `observe` and `moderate` grants and the moderator requirement. Refs #71.
* docs: an RFC proposes SCIM provisioning: the mapping to users and groups, deactivation, bearer tokens and error rules. Refs #41.
* docs: an RFC proposes TOTP multi-factor authentication: storage, enrolment, the challenge in the authenticate flow and lockout. Refs #51.
* docs: an RFC proposes SAML authentication: SP initiated flow, signature policy, replay and signature wrapping defences and attribute mapping. Refs #46.
* event sinks: Splunk HEC requests set the `time` field from the event, so Splunk records when the event happened rather than when the batch arrived.
* security: a check for the `http` target proxy that refuses requests a web page in the browser could forge: a non loopback `Host`, another `Origin`, or a cross or same site fetch. Nothing calls it yet. Refs #68.
* security: cookie and redirect rewriting for the `http` target proxy. Cookies are named per target, so the cookie of one application never reaches another, and redirects to the application stay on the local listener. Nothing calls it yet. Refs #68.
* `hadd targets create` and `update kubernetes` accept `-kube-ca-certificate` and `-kube-tls-server-name`, which a target needs before anyone can connect to it (#910).
* Vault: the controller writes a system event when a credential store's server is on a release line that is not tested with hadd. Nothing is refused (#917).
* docs: a security policy for hadd. Vulnerabilities are reported through GitHub private vulnerability reporting, not to HashiCorp. Refs #954.
* docs: add `docs/rfc/notifications.md`, a draft design for approving or denying access requests from Slack and Microsoft Teams. It awaits independent security review; nothing is enabled. Closes #935.
* docs: the database targets and RDP injection RFCs are approved for building and record the answers to their security questions. No behaviour changes. Refs #28, #34.
* docs: the ssh credential injection, ssh session recording, kubernetes target and data masking designs are recorded as approved for building (#10).
* docs: the SCIM, SAML and MFA designs are approved for building. Refs #40, #45, #50.
* ssh: when the worker terminates an ssh session it sends a per-connection host key in the proxy handshake, and `hadd connect ssh` verifies it strictly (#909).
* docs: the live session observation and moderated sessions design is approved. Note for the release that adds them: grants with `actions=*` on sessions will include `observe` and `moderate`. Refs #71.
* docs: a user guide for kubernetes targets (#339).
* fix: the admin UI can add another alias from the page of a target that already has one. Refs #671.
* web UI: create, edit and filter `kubernetes` targets, with the CA certificate and TLS server name fields (#992).
* feat: searching the target list of the desktop client for an alias finds the target. Refs #671.
* web UI: the light theme uses the hadd indigo colors. The dark theme is unchanged. Refs #670. Closes #984.
* web UI: list, view, create, approve, deny, cancel and revoke access requests in a project (#993, #994).
* feat: the admin UI target list shows each target's aliases, and searching it for an alias finds the target. Refs #671.
* ui: the web UI uses hadd artwork in place of the upstream logos, icons and product screenshot. Refs #670.
* fix: the new worker page of the web UI installs a checksum-verified hadd release instead of the upstream `boundary` package. Refs #670.
* ui: the web UI calls the product hadd, and its support link goes to the hadd issue tracker. Refs #670.
* web UI: list and revoke auth tokens (#1016).
* web UI: list, view, create, edit and delete runbooks (#995, #996).
* web UI: a monthly active users page in the global scope (#1019).
* ui: the desktop client is named hadd with its own icons, bundles a checksum-verified hadd CLI, and no longer downloads or offers upstream software. Refs #670.
* web UI: list, rotate and destroy scope encryption keys (#1024).
* security: a runbook target selector now accepts only well-formed target ids; a name or alias is refused as an invalid argument. Closes #1033.
* Security: host catalogs refuse a `role_external_id` that starts with `hadd:`, which is reserved for external ids that hadd derives. A catalog already stored with such a value must change it in order to be updated.
* docs: the target aliases page lists `hadd access-requests create -target` and says runbook target selectors take ids. Refs #671.
* Vault support policy: the newest patch of each release line HashiCorp still supports. Vault 1.21.4 and 1.19.5 are tested alongside 2.2.3 (#1057, #1058).
* web UI: the dark theme uses the hadd indigo colors. Refs #670. Closes #1036.
* ui: the navigation home link shows the hadd mark. Refs #670.
* web UI: view and reinitialize the worker certificate authority (#1020).
* web UI: in the desktop client, Targets, Sessions and Settings move from the sidebar to a navigation row above the content. Refs #670. Closes #1043.
* web UI: create a controller-led worker and copy its activation token (#1044).
* docs: the README lists what differs from Boundary CE as of now, with unfinished work marked as such.
* docs: the target aliases page describes finding and managing aliases in the admin UI and desktop client. Refs #671.
* web UI and desktop: sign-in asks for the second factor, a code or a recovery code (#1076).
* Worker: fix a proxy connection failing when the client's first message arrived before the websocket upgrade finished. The worker dropped its first byte and closed the connection with "unexpected rsv bits set".
* docs: the README says that the web UI in release binaries and signed checksums start with the next release.
* web UI: a top bar and a navigation row replace the dark sidebar. The current scope is shown beside the logo, and Targets and Sessions come first in a project. Refs #670. Closes #986.
* web UI: a light, dark and follow-system theme switcher is shown on every screen of the admin and desktop UIs. Refs #670. Closes #1037.
* AI analyzer: the `analyzer_rules` configuration block is refused as not yet supported instead of being ignored, and its validator and hashed encoding are added. Nothing is enabled (part of #1029).
* fix: the web UI no longer keeps a worker activation token that arrives after you leave the page (#1118).
* web UI: targets are shown as cards with filter chips for their types, and Cmd/Ctrl K moves focus to the target search. The target ID is on the target's page. Refs #670. Closes #988.
* `hadd connect http -style browser` opens the local listener in the default browser and keeps the proxy running until the session ends.
* web UI: the worker certificate authority link and its Reinitialize button show only with the matching permission (#1105).
* web UI: create, edit and view OCI and Alibaba Cloud host catalogs, host sets and discovered hosts. Refs #871. Closes #987.
* `hadd connect ssh` works when the temporary directory path has a space.
* security: live session observers get the output of a shell or of a command with a pty only, never of `sftp`, `scp` or other commands without a pty. Nothing enables observation yet. Closes #975.
* The AI analyzer refuses a model response over 1 MiB.
* fix: in the SCIM request handling, which is not served yet, a deleted user leaves the source's groups, a deactivation applies even in an otherwise invalid request, a cancelled create leaves nothing behind and a lost rename is reported. Refs #42.
* **On upgrade, review grants on sessions:** there are two new grant actions, `observe` and `moderate`, and a grant with `actions=*` on sessions includes both. Neither does anything yet: `POST /v1/sessions/{id}:observe` checks the `observe` grant and then answers that observing is not yet supported. Refs #70.
* fix: the client cache database is now `~/.hadd/cache.db`, not `~/.boundary/cache.db`, which Boundary CE also uses. The new cache starts empty and refills from the controller. The old file is not read, copied or deleted. Delete it yourself only if you do not use Boundary CE. Closes #1143.
* fix: in the SCIM storage, which nothing serves yet, a member change that runs while a user is deleted can no longer add the user back. Refs #43.
* web UI: pin targets and show only the pinned ones. Pins are kept in the browser. Refs #670. Closes #1156.
* fix: a badly formed alias value is now answered with 400 InvalidArgument naming the `value` field, instead of 500 Internal with the database constraint name. Closes #1135.
* fix: the web UI tells screen readers which section of the navigation is current. Refs #1169.
* fix: `hadd database init -format=json` no longer prints plain text lines about skipped resources ahead of the JSON. Closes #1134.
* docs: the event sink examples set `audit_enabled = true`, without which no audit events are sent. Closes #1133.
* web UI: create and edit Kubernetes host catalogs and their host sets (#1157).
* `hadd targets create ssh` and `update ssh` set the SSH host key policy with `-host-key-policy-key` and `-host-key-policy-ca`, so credential injection can be set up from the CLI (#9).
* The `kubernetes` host plugin now ends a catalog sync after one minute, stops at 10,000 objects however the API server pages them, and does not let the operator ranges include the Oracle Cloud IPv6 metadata address.
* ui: the sign-in, password and setup pages and the desktop header use the hadd mark that stays visible on the dark theme (#1158).
* Every change of an `ssh` target's host key policy writes an audit event with the actor, the target and SHA-256 fingerprints only (#446).
* ui: add host catalog and host set forms for the `awsrds` host plugin, and show the DNS names of a plugin host that has them (#1160).
* security: a CA certificate value that contains a private key is refused by `-upstream-ca-certificate` and `-kube-ca-certificate` before it is sent, and the controller redacts it from the request in audit and observation events.
* cli: `hadd auth-methods update ldap` no longer resets settings you did not
  pass. Before, any update turned off `start-tls`, `discover-dn`,
  `anon-group-search`, `enable-groups`, `use-token-groups` and `insecure-tls`,
  and reset `max-page-size`. Check your LDAP auth methods if you have updated
  them with the CLI, especially `start_tls` on `ldap://` URLs.
* http targets: a static `json` credential with a `token` key can be added as an injected application credential, and the worker sends it as `Authorization: Bearer`. Other target types do not accept it. Closes #1144.
* feat: the API gets and lists registered session recordings, in the scope of their storage bucket, with `session-recording` grants `read` and `list`. Download, delete and policy actions are still unimplemented, and no recording can be made until storage buckets can be created. Closes #1174.

### Internal

* Recording bucket: `LookupSession` now gives the owning worker the storage
  plugin name and the bucket's non-secret attributes next to the existing bucket
  credential. A bucket whose plugin or attributes cannot be read is not sent.
  Nothing uses these values yet, so recording stays unavailable.
* ai analyzer: add the risk level and action table of a statement analyzer, failing closed when a statement can not be classified. Library only; nothing calls it yet. Refs #252.
* worker: add a bounded fan-out of live session output that never delays the session. Library only; no one can observe a session yet. Refs #72.
* tests: fix malformed JSON in the SSH, RDP and TCP target tests that made `TestAuthorizeSessionTypedCredentials` fail against Vault.
* feat: library for time-based one-time passwords (RFC 6238) with replay refusal. Password authentication does not use it yet. Refs #50.
* feat: library to generate and match one-time MFA recovery codes, storing only hashes. Password authentication does not use it yet. Refs #50.
* feat: library to generate and check SCIM bearer tokens, storing only their hash. No SCIM endpoint exists yet. Refs #40.
* feat: library parsing SCIM user PATCH requests (rename and deactivate), refusing anything it does not understand. No SCIM endpoint exists yet. Refs #40.
* ai analyzer: add a trigger that selects which statements are classified, matching a keyword anywhere in the statement. Library only. Refs #252.
* ai analyzer: add redaction of secrets, quoted strings and numbers from a statement before it is sent to a model. Library only. Refs #252.
* ai analyzer: add a bounded, expiring cache of classifier results keyed on a digest of the whole statement. Library only. Refs #252.
* database audit: add a reader of the statements a PostgreSQL client sends. Library only. Refs #32.
* database audit: add a reader of the statements a MySQL client sends. Library only. Refs #32.
* masking: a rule can select an `iban` detector for international bank account numbers. Masking rules are not configurable yet. Refs #87.
* feat: the controller can build an ssh session input that carries an injected credential encrypted to the worker. Nothing sets a credential yet, so credential injection is still not enabled. Refs #5.
* fix: `hadd connect redis` now starts `redis-cli` with `--askpass` when no password is brokered. The flag was put in the environment, so it was never prompted. ([issue #794](https://github.com/paktek123/hadd/issues/794))
* feat: library parsing the SCIM `eq` filter and refusing every other form. No SCIM endpoint exists yet. Refs #40.
* feat: a library that lists the Services or Pods matching a label selector in a Kubernetes cluster as host addresses, for a future Kubernetes host catalog. It needs the cluster CA and a token, and returns nothing on any error. Nothing calls it yet. Refs #61.
* feat: library that locks an account after repeated wrong second factor codes. Password authentication does not use it yet. Refs #50.
* feat: library for the short lived authenticated token between the password step and the second factor step of a login. Password authentication does not use it yet. Refs #50.
* feat: library building a SAML AuthnRequest redirect URL to https identity providers. No SAML auth method exists yet. Refs #45.
* feat: library checking issuer, audience, recipient, request id and validity window of a SAML assertion. No SAML auth method exists yet. Refs #45.
* feat: library reading SAML identity provider metadata, refusing DTDs and non-https endpoints. No SAML auth method exists yet. Refs #45.
* feat: library refusing a SAML assertion that was already used (per process). No SAML auth method exists yet. Refs #45.
* feat: library parsing and validating the SCIM User resource; passwords are never read. No SCIM endpoint exists yet. Refs #40.
* feat: library parsing and validating the SCIM Group resource, refusing nested groups. No SCIM endpoint exists yet. Refs #40.
* feat: library parsing SCIM group membership PATCH requests, refusing anything it does not understand. No SCIM endpoint exists yet. Refs #40.
* feat: library writing SCIM error and list responses and reading paging parameters. No SCIM endpoint exists yet. Refs #40.
* feat: handler for the SCIM service provider configuration document. It is not mounted: no SCIM endpoint exists yet. Refs #40.
* feat: library writing SAML service provider metadata that always requires signed assertions. No SAML auth method exists yet. Refs #45.
* feat: library mapping verified SAML assertion attributes to account fields. No SAML auth method exists yet. Refs #45.
* feat: a library that logs in to a PostgreSQL server with a credential the client never sees, the first part of PostgreSQL credential injection. SCRAM-SHA-256 by default, MD5 only on request, and cleartext or unauthenticated logins are refused. Nothing calls it yet. Refs #31.
* feat: library deciding whether a second factor is recent enough for a sensitive action. No target can require MFA yet. Refs #50.
* The controller can put the injected credential of an ssh session into the worker session input, encrypted to that worker. Credential injection on ssh targets still cannot be configured. Refs #5.
* The worker can open a session's storage bucket through the storage plugin and upload a finished ssh recording to it. Session recording on ssh targets still cannot be enabled. Refs #455.
* The AI analyzer library can now decide the action for a statement, failing closed when it can not be classified. It is not used by any session yet. Refs #252.
* An ssh session keeps the host key policy its target had when the session was authorized. Refs #876.
* feat: library writing SCIM User and Group resources. No SCIM endpoint exists yet. Refs #40.
* feat: handlers for the SCIM ResourceTypes and Schemas documents. They are not mounted: no SCIM endpoint exists yet. Refs #40.
* feat: library refusing SAML responses with the shapes signature wrapping relies on, before verification. No SAML auth method exists yet. Refs #45.
* security: the SAML libraries refuse an assertion without bearer subject confirmation or without a persistent NameID. No SAML auth method exists yet. Refs #45.
* feat: database storage for TOTP second factors of password accounts, with encrypted secrets, attempt lockout and single use codes. Password login does not use it yet. Login challenge tokens containing line breaks are refused, so a token has one spelling. Refs #50.
* feat: database storage for SCIM provisioning sources, their hashed bearer tokens and the users and groups each manages. No SCIM endpoint exists yet. Refs #40.
* The ssh session input can carry a signed user certificate with the injected private key. Credential injection on ssh targets still cannot be configured. Refs #8.
* feat: database listing and filtering of the users and groups a SCIM source manages. No SCIM endpoint exists yet. Refs #40.
* feat: database operations to list and delete SCIM sources and list their tokens. No API or CLI manages them yet. Refs #40.
* feat: database operations to count and replace MFA recovery codes; replacing needs a current TOTP code. Password login does not use the factor yet. Refs #50.
* database proxy: a library that reads a PostgreSQL client's startup messages, declines encryption on the already encrypted client leg, discards the user name and refuses parameters outside an allow-list, including `replication` (`internal/daemon/worker/proxy/postgres/startup`). Nothing calls it yet. Refs #31.
* database proxy: a registry that gives a PostgreSQL client its own random cancel key and maps it to the server's key, only within the same session (`internal/daemon/worker/proxy/postgres/cancel`). Nothing calls it yet. Refs #31.
* database proxy: a library that tells a PostgreSQL client its session is ready, forwarding only an allow-list of server parameters so the injected user name is not shown (`internal/daemon/worker/proxy/postgres/greeting`). Nothing calls it yet. Refs #31.
* database proxy: the query audit record of the RFC, with the statement verb from a fixed list and its length, and never the statement text, values or server messages (`internal/dbaudit/queryaudit`). Nothing emits it yet. Refs #32.
* database proxy: an allow-list of MySQL protocol commands for proxied sessions; `COM_CHANGE_USER`, replication and server administration commands are refused, and a server request for a client file is recognised (`internal/daemon/worker/proxy/mysql/commands`). Nothing calls it yet. Refs #33.
* RDP proxy: a library for the X.224 connection request and confirm on both legs; standard RDP security is always refused and the server leg requires Network Level Authentication (`internal/daemon/worker/proxy/rdp/negotiation`). Nothing calls it yet. Refs #37.
* RDP proxy: a filter that removes static virtual channels, such as clipboard and drive redirection, from the client's network data unless a channel is named (`internal/daemon/worker/proxy/rdp/channels`). Nothing calls it yet. Refs #37.
* database proxy: a library for both MySQL logins of a proxied session. It logs in to the server over verified TLS with `caching_sha2_password` or `mysql_native_password`, and discards the client's user name and authentication data without offering TLS, compression or `LOAD DATA LOCAL` (`internal/daemon/worker/proxy/mysql/handshake`). Nothing calls it yet. Refs #33.
* database proxy: a library that upgrades the connection to a PostgreSQL server to TLS, verifying the certificate chain and server name against the given CA, with no plain text fallback or way to skip verification (`internal/daemon/worker/proxy/postgres/upstreamtls`). Nothing calls it yet. Refs #31.
* feat: database storage for SAML auth methods and accounts. SAML login is not available. Refs #45.
* feat: database storage for outstanding SAML requests and used assertions, shared by all controllers. SAML login is not available. Refs #45.
* feat: the upstream side of the `http` target proxy: verified TLS with no way to skip it, and injection of a Basic or Bearer credential that is never sent over plain http. Nothing calls it yet. Refs #68.
* SSH credential injection: end-to-end test from the controller session input to the upstream server (#792).
* SSH credential injection: a stored SSH certificate credential is carried to the worker with its private key. ssh targets still do not accept injected credentials (#912).
* AI analyzer library: every triggered evaluation is audited with ids only, and a statement that cannot be recorded is blocked. Nothing uses the analyzer yet (#914).
* test: the `access_request` SQL test now runs; its directory was not listed. The SQL test run fails if any test file is left unlisted. ([issue #918](https://github.com/paktek123/hadd/issues/918))
* Worker: a test that start recovers ssh recording scratch before any session can be accepted (#259).
* feat: the audit record of one request of an `http` target session: ids, method, the first path segment, status and byte counts, never headers, bodies, query values or later path segments. Nothing calls it yet. Refs #69.
* feat: the protocol message that will carry an `http` target session to its worker, with the injected credential in an encrypted field. Nothing sends or reads it yet. Refs #68.
* feat: database operations to update a SCIM user link and stop managing a group. No SCIM endpoint exists yet. Refs #40.
* SSH session recording: the worker refuses a session when its storage bucket does not take a test write at session start, before the upstream is dialled (#906).
* ui: the web UI source now lives in `hadd-ui/`, a copy of `hashicorp/boundary-ui` under its own license, and `make build-ui` builds from it. Release workflows still fetch the upstream UI. Refs #670.
* ci: lint, test and build the web UI when `hadd-ui/` changes. Refs #670.
* feat: migration 131 adds the database schema of the `http` target type. Nothing can create one yet. Refs #67.
* test: the kubernetes target is tested against a real kind cluster in CI (#26).
* ci: a weekly job opens an issue for each new HashiCorp Vault release (#672).
* database proxy: a library that serves one MySQL session on the worker. It logs in with the injected credential over verified TLS, passes only allowed commands, writes a query audit record for each query, prepare and execute, and ends the connection when a record cannot be written (`internal/daemon/worker/proxy/mysql/relay`). No handler is registered, so nothing calls it yet. Refs #33, #32.
* database proxy: a library that serves one PostgreSQL session on the worker. It logs in with the injected credential over verified TLS, relays the protocol, writes a query audit record for each statement and ends the connection when a record cannot be written. It also ends the connection, after sending the server's error, when a `COPY FROM STDIN` fails and the client had sent a `Sync` ahead of the copy data, as extended protocol clients do, because later answers could then be recorded against the wrong statement. The client's allowed startup parameters are now passed to the server (`internal/daemon/worker/proxy/postgres/relay`). No handler is registered, so nothing calls it yet. Refs #31, #32.
* feat: SCIM group member changes can be applied, limited to groups and users the source manages. No SCIM endpoint exists yet. Refs #40.
* docs: `docs/rfc/runbooks.md` is approved for building; a runbook run requires approval by default, bound to the commit, script hash, parameters, requester, target and session (owner decision on #89). Nothing is enabled. Closes #928.
* runbooks: an approval binding now covers a hash of the parameter values, the requester, the target and the session, so an approval cannot be used for a different run. Not wired; nothing is enabled. Closes #934.
* notifications: add a library that authenticates a Slack approve or deny button press (signature, five minute window, replay refused). Not wired; no endpoint accepts callbacks. Closes #929.
- CI runs the Vault credential store and library tests once for each release listed as supported, weekly and when the Vault code or the list changes (#1046).
* notifications: add a library that authenticates a Microsoft Teams outgoing-webhook approve or deny command (HMAC, five minute window, replay refused). Not wired; no endpoint accepts callbacks. Closes #930.
* notifications: add the chat user mapping library for approval callbacks: administrator-written entries only, one to one per workspace, unknown users map to nobody. Not wired; no configuration accepts it. Closes #931.
* guardrails: add `CompileWithStored`, so stored rules only add to the configured ones and unreadable stored rules return no set. Not wired; nothing is accepted or stored. Closes #932.
* guardrails: add rule administration logic for stored rules: explicit permission, audit before every change, and a change that weakens a rule is refused while the administrator has a covered session. Not wired; there is no API, grant type or storage. Closes #933.
* security: the release workflow signs `SHA256SUMS` with Ed25519 (`SHA256SUMS.sig`) and refuses to publish without the signing key. Nothing verifies the signature on download yet. Refs #1035.
* runbooks: add single-use run approval state: no self-approval, lifetime of at most 7 days, one successful use. Not wired. Closes #945.
* notifications: add the library that applies a chat callback's approve or deny as the mapped user, writing the callback record first. Not wired. Closes #946.
* feat: password login asks an account with a confirmed TOTP factor for a code before it gets a token. No API or CLI enrols a factor yet. Refs #50.
* notifications: add the library that reads a mapped user's approval authority without a hadd token, by the same grant rules as the API. Not wired. Closes #956.
* session recording: the controller can create the record of a recorded session, only for the worker its connections are authorized on; nothing calls it yet (#916).
* feat: SAML assertion signature verification with gosaml2 and goxmldsig. SAML login is not available. Refs #45.
* RDP proxy: a library for Network Level Authentication from the worker to an RDP server, CredSSP with NTLMv2, using the injected credential. The password is sent only over verified TLS and after the server has proved itself, and CredSSP versions below 5 are refused. NTLMv2 is weaker than Kerberos, and servers or accounts that forbid NTLM cannot be used (`internal/daemon/worker/proxy/rdp/nla`). Nothing calls it yet. Refs #37.
* ai analyzer: a model client that classifies redacted statements over HTTPS through netguard; nothing calls it yet (#880).
* feat: a user deactivated by a SCIM source gets no auth token or session, and loses the ones it has. No SCIM endpoint exists yet. Refs #40.
* feat: the reverse proxy that serves a connection of an `http` target session: it refuses browser-forged requests, injects the credential, verifies the application, keeps cookies apart and audits every request. It refuses `TRACE`, which would show the user the injected credential, and rewrites `Origin` to the application's own only after the browser checks pass. It is not registered with the worker yet. Refs #68.
* feat: the SSH worker proxy can copy the masked terminal output of a session to observers without ever delaying the session. The worker does not enable it yet: nothing can observe a session. Refs #72.
* feat: the rules for who may observe or moderate a live session, and the audit record of it. Nothing calls them yet. Refs #73.
* runbooks: add the gate for a session that carries a run: one session channel and one exec request, after which only the approved parameters and script are sent to the target. Not used by any worker yet. Closes #965.
* runbooks: add a Git fetcher that reads one pinned commit of an operator-listed repository over verified HTTPS through the guarded dialer, with size and file limits and no checkout. SSH is refused. Not wired. Adds the go-git dependency and raises several golang.org/x modules. Closes #964.
* guardrails: add the schema for stored rules (migration 133). Nothing reads or writes it, and `require_review` is rejected. Closes #979.
* Add the database schema of the `postgres` and `mysql` target types. Nothing creates these targets yet.
* Add a library that rewrites the RDP client's connect request: it removes redirection channels and the UDP transport offer. Nothing uses it yet.
* Fix the host certificate test that stopped building its input with `golang.org/x/crypto` 0.60.0.
* CI runs the full Go test suite on every push to `main`.
* CI bounds the grants fuzz run by executions, so it no longer fails at the time limit.
* host catalogs: groundwork for an Oracle Cloud Infrastructure host plugin (`internal/host/ocicompute`): attribute validation, instance discovery and tag filters. It is not registered, accepts no credentials and cannot be used yet. Adds the `github.com/oracle/oci-go-sdk/v65` dependency (Refs #871, #982).
* host catalogs: groundwork for an Alibaba Cloud ECS host plugin (`internal/host/alicloudecs`): attribute validation, instance discovery and tag filters. It is not registered, accepts no credentials and cannot be used yet. Adds the `github.com/alibabacloud-go/ecs-20140526/v7` dependency (Refs #871, #983).
* The MySQL session relay records a statement before it reaches the database, so nothing runs unrecorded while the audit sink is down. The relay is not used yet.
* The PostgreSQL session relay records a statement before it reaches the database, so nothing runs unrecorded while the audit sink is down. The relay is not used yet.
* notifications: add Slack and Teams formatters that show an approver the requester, targets, scope and duration of a new access request. No destination uses them yet. Closes #1041.
* Add the message that will carry a database session to the worker, and its checks. Nothing sends it yet.
* feat: request handling for SCIM Groups and discovery, not served on any listener yet. Refs #40.
* access requests: add a test that repointing a target alias after a request is filed changes nothing on it. Closes #1051.
* Add the writer of database query audit events, which refuses when audit events are disabled unless unaudited sessions are allowed. Nothing uses it yet.
* Keep the audit classification of the database protocol messages when the code is regenerated.
* feat: workers can serve the sessions of an `http` target: each request is an audit event, and a session is refused when audit events are disabled. The controller does not create such sessions yet. Refs #68, #69.
* The README has a sponsor button.
* test: two UI tests no longer fail at random: the time-remaining helper test pins the clock, and tests no longer query their database after closing it (#1103).
* ci: `build.yml` builds the web UI in its own read-only job without stored credentials, and the Go builds use that output (#1113).
* access requests: chat decisions can check a mapped user's explicit approve or deny grant. Nothing calls it yet. Closes #1070.
* feat: the checks of a SAML login, not reachable from any endpoint yet. Refs #45.
* Add the worker handlers of database sessions. They refuse a session when audit events are disabled unless unaudited sessions are allowed, and end it when a query cannot be recorded. Nothing uses them yet.
* ci: the kubernetes end to end test waits for the dev worker to report before it authorizes a session, which failed at random.
* notifications: the chat user mapping refuses the reserved ids u_anon, u_auth and u_recovery. Closes #1069.
* feat: `hadd authenticate password` prompts for the second factor. Refs #52.
* The http proxy sends the target's port in `Host` when it is not the default for the scheme.
* notifications: add the HTTP handler for chat approve and deny callbacks. It is not registered and has no configuration. Closes #1074.
* feat: the SAML login endpoints and confirmation page, not yet served. Refs #45.
* Vault release watch: a new patch on an older tested release line now opens an issue (#1061).
* runbooks: add database storage for run approvals (migration 135), where the database refuses self-approval and reuse. Nothing creates an approval yet. Closes #1077.
* ssh recording: the worker registers each recording with the controller at session start, authenticated by its node credentials, and the session is refused if that fails. Recording still can not be enabled (#977).
* feat: the `http` target type has its domain subtype, store messages and repository support. The API and CLI still refuse to create one. Refs #67.
* access requests: chat decisions can check that a mapped user exists and is not deactivated. Nothing calls it yet. Closes #1080.
* feat: SCIM Groups request handling supports replacing a group. It is not served on any listener yet. Refs #43.
* feat: SAML auth methods have active and inactive states, and only an active one can log in. SAML login is not served yet. Refs #45.
* Fix a flaky controller test that could fail while shutting down its test server.
* Guardrails: added a database repository for stored rules (internal/guardrails/ruledb). Nothing uses it yet, so no rule can be stored or enforced. (#1099)
* feat: request handling for SCIM Users, not served on any listener yet. Refs #42.
* Test helper: `WorkerRPCInterval` now applies to a test worker that is given its own config, so `TestIPv6Listener` no longer depends on which controller a 10 second report lands on (#1132).
* feat: the SCIM request handling, which is not served yet, renames a group and changes its members in one transaction. Refs #43.
* Notifications: added Approve and Deny buttons to the Slack message format for approvers. Nothing sends it yet, so a Slack callback is still refused. (#90)
* feat: the controller serves SAML logins for an active SAML auth method. No API or CLI creates or activates one yet. Refs #45.
* Guardrails: the database now keeps each replaced or deleted version of a stored rule. Nothing can store a rule yet. (#88)
* feat: in the SCIM request handling, which is not served yet, the hadd user is named after the userName and the display name is kept on the account. Refs #42.
* Guardrails: an update that changes nothing no longer reports or audits a new rule version. Nothing can store a rule yet. (#88)
* CLI: `connect http` requests the local listener over plain HTTP for sessions of an `http` target, which can not be created yet, and refuses `-host`, `-scheme https` and a non-loopback `-listen-addr` for them. Adds a documentation page for `connect http`. Refs #69.
* feat: the controller serves SCIM on the API listener when `scim_public_url` is set. No API or CLI creates a source or token yet. Refs #40, #42, #43.
* feat: the controller can build the session of an `http` target for a worker, with the target's injected user name and password encrypted to that worker. `http` targets can not be created yet. Closes #68.
* The Vault release watch now limits only the versions that have no issue yet, so filed but untested releases no longer stop it from reporting newer ones.
* test: the client cache search test no longer hangs at random while cleaning up (#1189).
* RDP worker library: a handshake that signs in to the RDP server with the injected credential over verified TLS before it answers the client, and removes all static channels from what the server is sent. Nothing calls it yet (Refs #37).
* RDP worker library: the server's Connect Response is rewritten to match what the client asked for, giving removed channels IDs that only the worker answers for, and CI runs FreeRDP 2 and 3 against the client leg (Refs #37).
* `postgres` and `mysql` target domain types (`tpg_` and `tmy_` ids) with repository support and stored CA and server name. Not reachable yet: no binary imports them, so the API has no such target types (Refs #30, #33).
* RDP worker library: a relay that lets the client send only on the channels the server gave the worker, answers for removed channels and ends a connection the server tries to redirect. Nothing calls it yet (Refs #37).
* test: an end to end test of an `http` target covers credential injection, the refusal of requests from other web pages and the audit event of each request, and `docs/connect-http.md` describes those events. Closes #69.

## 0.22.5 (2026/12/26)

### Major changes

None in this release.

### Minor changes and bug fixes

* fix: the built-in masking rules of a recorded session no longer count against the rule limit, so a recorded session accepts as many configured rules as other sessions. Refs #87. ([PR #727](https://github.com/paktek123/hadd/pull/727))
* security: a masking rule `replacement` with a C1 control character or a Unicode format character, such as a bidirectional override, is now refused. Refs #87. ([PR #728](https://github.com/paktek123/hadd/pull/728))
* fix: a `file://` notifier secret that ends with a Windows line ending no longer keeps the carriage return, which broke SMTP logins and webhook signatures. Refs #90. ([PR #729](https://github.com/paktek123/hadd/pull/729))
* fix: creating an access request in a scope that does not exist is answered as an invalid request instead of an internal error. Refs #3. ([PR #731](https://github.com/paktek123/hadd/pull/731))
* security: the external authorizer's `group_ids` now includes the user's OIDC and LDAP managed groups. Before, a rule keyed on a managed group never matched. Refs #3. ([PR #732](https://github.com/paktek123/hadd/pull/732))
* fix: a connection that is refused because its ssh or kubernetes session input cannot be built no longer counts against the session's connection limit. Refs #1. ([PR #734](https://github.com/paktek123/hadd/pull/734))
* fix: `hadd session-recordings download -output` can again overwrite a writable file in a directory where no new file can be created. The old file is still kept when the download fails. Refs #14. ([PR #735](https://github.com/paktek123/hadd/pull/735))

### Internal

* docs: the event sinks page states that a `tcp` or `tls` syslog message over 64 KiB is dropped and counted. Refs #54. ([PR #733](https://github.com/paktek123/hadd/pull/733))
* fix: the built-in masking rules of a recorded session no longer count against the rule limit, so a recorded session accepts as many configured rules as other sessions. Refs #87.
* security: a masking rule `replacement` with a C1 control character or a Unicode format character, such as a bidirectional override, is now refused. Refs #87.
* fix: a `file://` notifier secret that ends with a Windows line ending no longer keeps the carriage return, which broke SMTP logins and webhook signatures. Refs #90.
* fix: creating an access request in a scope that does not exist is answered as an invalid request instead of an internal error. Refs #3.
* security: the external authorizer's `group_ids` now includes the user's OIDC and LDAP managed groups. Before, a rule keyed on a managed group never matched. Refs #3.
* docs: the event sinks page states that a `tcp` or `tls` syslog message over 64 KiB is dropped and counted. Refs #54.
* fix: a connection that is refused because its ssh or kubernetes session input cannot be built no longer counts against the session's connection limit. Refs #1.
* fix: `hadd session-recordings download -output` can again overwrite a writable file in a directory where no new file can be created. The old file is still kept when the download fails. Refs #14.
* test: `TestRotationTicking` waits for the worker's first credential rotation instead of sleeping for a fixed time, so a slow or unlucky timer no longer fails it. Refs #779.
* security: an access request grant written so that the audit log could not show it (for example `type=Target` or a repeated action) is now refused. Refs #3.
* fix: a syslog event sink whose port is not a number from 1 to 65535 is now refused at load. Before, the controller started and lost every event sent to that sink. Refs #54.
* fix: more than 32 `notifier` blocks are refused at load, instead of loading and leaving the access request API unregistered. Refs #90.
* fix: an access request written with `id=` can be approved by a holder of the same grant written with `ids=`. Refs #3.
* fix: `hadd runbooks` and `hadd access-requests` table output turns line breaks and tabs in descriptions and justifications into spaces instead of dropping them, which joined words. Refs #89, #3.
* fix: `hadd access-requests create` refuses a `-duration-seconds` value with a fraction of a second instead of silently rounding it down. Refs #3.
* security: `masking_rules` and `guardrail_rules` blocks written inside `controller`, `worker` or `events` are now refused like top-level ones, instead of being silently ignored. Refs #411.
* fix: the kubernetes target CA certificate validation refuses text, broken blocks and PEM headers around the certificates. Refs #26.
* fix: a recording export with the largest possible size limit no longer writes nothing and reports success. Refs #14.
* docs: the access requests page sets a `max_ttl` that its examples fit and says the cap applies when a request is created. Refs #3.
* security: the outbound network guard now blocks the IPv6 site-local range `fec0::/10`. Refs #54.
* docs: the policy engine page no longer lists a `grants_deny` audit reason that the controller never writes. Refs #3.
* docs: the OTLP walk-through on the event sinks page names the variable the controller reads and links the right example. Refs #54.
* security: `hadd targets` `-session-max-seconds` for ssh, tcp and rdp targets refuses negative, sub-second and too large durations, which wrapped around to a different session lifetime.
* fix: an empty first argument, such as an unset shell variable, no longer makes the CLI panic. Refs #671.
* fix: `hadd session-recordings download -output` refuses a symbolic link to a missing file, which could keep a truncated recording after a failed download. Refs #14.
* security: `hadd connect kube` no longer prints a brokered credential whose token it wrote to the kubeconfig when the secret also has password, username or private key fields. Refs #26.
* fix: an empty first argument, such as `hadd targets read ""` or `hadd connect "$UNSET"`, no longer crashes the CLI. Refs #671.

## 0.22.4 (2026/12/26)

### Major changes

None in this release.

### Minor changes and bug fixes

* security: creating or approving an access request is refused as not yet supported unless the scope is a project and every grant has exactly the action `authorize-session`, the only access an approval can give. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #626](https://github.com/paktek123/hadd/pull/626))
* security: the external authorizer now receives the user's `group_ids` and `role_ids`; before, both were empty, so rules keyed on them never matched. Refs #3 ([PR #658](https://github.com/paktek123/hadd/pull/658))
* Runbooks: create, update and delete are recorded in the audit log, before the
  change, and are refused if the record cannot be written. They were system
  events before. ([#666](https://github.com/paktek123/hadd/issues/666)) ([PR #667](https://github.com/paktek123/hadd/pull/667))
* fix: in a process that runs a controller and a worker, shutting down the worker no longer closes the network event sinks, so the events the controller writes while it shuts down are delivered. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #673](https://github.com/paktek123/hadd/pull/673))
* security: a session allowed by an approved access request now ends no later than the request. Before, it lasted the full session maximum of the target. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #674](https://github.com/paktek123/hadd/pull/674))
* fix: the `access_request.expired` notification is now sent for a pending request that expires. Before, it could not be built and only a notify-failed audit event was written. Refs [#90](https://github.com/paktek123/hadd/issues/90) ([PR #675](https://github.com/paktek123/hadd/pull/675))
* fix: a `notifier` url with a fragment is refused when the configuration loads. Before, the controller started and then left the access request API unregistered. Refs [#90](https://github.com/paktek123/hadd/issues/90) ([PR #676](https://github.com/paktek123/hadd/pull/676))
* fix: when the collector refuses one request of a split `http` sink batch for good, the remaining requests are still sent. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #677](https://github.com/paktek123/hadd/pull/677))
* fix: records an OTLP collector rejects in a successful reply are counted as dropped, not delivered, and one refused request of a split batch no longer stops the rest. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #678](https://github.com/paktek123/hadd/pull/678))
* fix: runbook permission checks now apply grants made on the `children` of a parent scope. Before, those users were refused. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #679](https://github.com/paktek123/hadd/pull/679))
* fix: the access request audit record shows a supported grant whatever order its segments are written in. Before, a reordered grant was logged as `not-shown`. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #680](https://github.com/paktek123/hadd/pull/680))
* fix: an access request justification with a NUL byte or invalid UTF-8 is refused as invalid before anything is audited, instead of failing at the database. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #681](https://github.com/paktek123/hadd/pull/681))
* security: the guardrail rule set hash now changes when a rule is disabled, so a delivered set with a rule switched off no longer passes the hash check. Refs [#88](https://github.com/paktek123/hadd/issues/88) ([PR #682](https://github.com/paktek123/hadd/pull/682))
* fix: listing or reading a session recording export whose response has no scope no longer crashes the CLI. Refs [#14](https://github.com/paktek123/hadd/issues/14) ([PR #683](https://github.com/paktek123/hadd/pull/683))
* security: when a session reaches the blocked command limit, its other open ssh connections can no longer open channels or run commands. Refs [#88](https://github.com/paktek123/hadd/issues/88) ([PR #684](https://github.com/paktek123/hadd/pull/684))
* security: the runbook lint also catches a shell run by path (`/bin/sh -c`), with `c` grouped with other flags (`sh -ce`) or after several flags. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #685](https://github.com/paktek123/hadd/pull/685))
* fix: with `-output-curl-string`, approving, denying, cancelling or revoking an access request prints the decision request instead of the version read. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #686](https://github.com/paktek123/hadd/pull/686))
* security: the worker now picks the proxy handler from the target type and the session input the controller sends, and refuses any session it cannot run with everything enforced. Ssh and kubernetes sessions with session input reach their target only through the worker route. Plain tcp, rdp and ssh sessions are relayed as before. ([#665](https://github.com/paktek123/hadd/issues/665)) ([PR #689](https://github.com/paktek123/hadd/pull/689))
* event sinks: an OTLP `url` with a query string now posts to `.../v1/logs?query`; the logs path used to be appended inside the query (Refs #54). ([PR #695](https://github.com/paktek123/hadd/pull/695))
* event sinks: a network sink key written next to the `syslog`, `otlp` or `http` block instead of inside it now fails the config load; it used to be ignored (Refs #54). ([PR #696](https://github.com/paktek123/hadd/pull/696))
* event sinks: an OTLP header value holding a control character is now refused at startup instead of dropping every event (Refs #54). ([PR #697](https://github.com/paktek123/hadd/pull/697))
* netguard: an IPv6 address with a zone no longer slips past the blocked address ranges (Refs #90). ([PR #698](https://github.com/paktek123/hadd/pull/698))
* netguard: each address of a destination now gets a share of the dial time, so one unreachable address no longer blocks delivery to the others (Refs #90, #54). ([PR #699](https://github.com/paktek123/hadd/pull/699))
* access requests: the `cancelled` notification is now sent; with the database it was always refused for a missing decision time (Refs #90, #3). ([PR #700](https://github.com/paktek123/hadd/pull/700))
* guardrails: a prefix rule ending in white space (`sudo `) now matches `sudo reboot`; it used to match almost nothing (Refs #88). ([PR #701](https://github.com/paktek123/hadd/pull/701))
* session recording scratch store: a recording marked incomplete no longer keeps quota reserved for writes it can never make (Refs #12). ([PR #702](https://github.com/paktek123/hadd/pull/702))
* cli: `hadd connect` no longer ends on a hangup that the parent asked it to ignore, for example under `nohup` (Refs #398). ([PR #703](https://github.com/paktek123/hadd/pull/703))
* cli: `connect kube` refuses a kubeconfig whose `certificate-authority-data` or `tls-server-name` is not a string (an explicit `null` is refused too); it used to drop the value and fall back to the default trust (Refs #398). ([PR #703](https://github.com/paktek123/hadd/pull/703))
* cli: `session-recordings download -o` no longer destroys an existing file when the download fails, and reports a failed final write (Refs #14). ([PR #704](https://github.com/paktek123/hadd/pull/704))
* access requests: a grant must be written as `ids=...;type=...;actions=...` with each key once; JSON grants, repeated keys and other keys are refused because the audit log could not show them (Refs #3). ([PR #705](https://github.com/paktek123/hadd/pull/705))
* runbooks: create refuses a `scope_id` that is not a scope id, so caller text can no longer reach the audit record (Refs #89). ([PR #706](https://github.com/paktek123/hadd/pull/706))
* runbooks: a name or script path holding a bidirectional or C1 control character is refused (Refs #89). ([PR #707](https://github.com/paktek123/hadd/pull/707))
* runbooks: listing no longer runs one authorization check per definition to find its parent scope (Refs #89). ([PR #708](https://github.com/paktek123/hadd/pull/708))
* access requests: when the API is not registered (for example a notifier cannot be built), approved requests no longer grant anything, since nobody could revoke them (Refs #3). ([PR #709](https://github.com/paktek123/hadd/pull/709))
* cli: giving a target alias together with `-id`, `-target-id`, `-target-name` or `-authz-token` is now refused; one of them used to win silently (Refs #671). ([PR #711](https://github.com/paktek123/hadd/pull/711))

### Internal

* kubernetes targets: the API and Go SDK define `ca_certificate` and `tls_server_name`, and the API refuses both as not yet supported on create and update. Nothing is stored until the code that enforces them exists. (Refs [#406](https://github.com/paktek123/hadd/issues/406)) ([PR #586](https://github.com/paktek123/hadd/pull/586))
* vault: the credential store and library tests now start a Vault 2.2.3 server (test only, no behaviour change). Vault 2.2 is listed as supported only once CI has passed against it (Refs #688). ([PR #693](https://github.com/paktek123/hadd/pull/693))
* kubernetes targets: the controller now accepts the `kubernetes://` session endpoint when it builds the worker session input, so a session on a target with stored TLS trust material is relayed by the kubernetes handler. It used to expect `tcp://` and refused every kubernetes session. The API does not accept the trust material yet (Refs #26, #339). ([PR #694](https://github.com/paktek123/hadd/pull/694))
* docs: a page on referring to targets by alias, with CLI and API examples (Refs #671). ([PR #710](https://github.com/paktek123/hadd/pull/710))
  events before. ([#666](https://github.com/paktek123/hadd/issues/666))
* fix: in a process that runs a controller and a worker, shutting down the worker no longer closes the network event sinks, so the events the controller writes while it shuts down are delivered. Refs [#54](https://github.com/paktek123/hadd/issues/54)
* security: a session allowed by an approved access request now ends no later than the request. Before, it lasted the full session maximum of the target. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* fix: the `access_request.expired` notification is now sent for a pending request that expires. Before, it could not be built and only a notify-failed audit event was written. Refs [#90](https://github.com/paktek123/hadd/issues/90)
* fix: a `notifier` url with a fragment is refused when the configuration loads. Before, the controller started and then left the access request API unregistered. Refs [#90](https://github.com/paktek123/hadd/issues/90)
* fix: when the collector refuses one request of a split `http` sink batch for good, the remaining requests are still sent. Refs [#54](https://github.com/paktek123/hadd/issues/54)
* fix: records an OTLP collector rejects in a successful reply are counted as dropped, not delivered, and one refused request of a split batch no longer stops the rest. Refs [#54](https://github.com/paktek123/hadd/issues/54)
* fix: runbook permission checks now apply grants made on the `children` of a parent scope. Before, those users were refused. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* fix: the access request audit record shows a supported grant whatever order its segments are written in. Before, a reordered grant was logged as `not-shown`. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* fix: an access request justification with a NUL byte or invalid UTF-8 is refused as invalid before anything is audited, instead of failing at the database. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* security: the guardrail rule set hash now changes when a rule is disabled, so a delivered set with a rule switched off no longer passes the hash check. Refs [#88](https://github.com/paktek123/hadd/issues/88)
* fix: listing or reading a session recording export whose response has no scope no longer crashes the CLI. Refs [#14](https://github.com/paktek123/hadd/issues/14)
* security: when a session reaches the blocked command limit, its other open ssh connections can no longer open channels or run commands. Refs [#88](https://github.com/paktek123/hadd/issues/88)
* security: the runbook lint also catches a shell run by path (`/bin/sh -c`), with `c` grouped with other flags (`sh -ce`) or after several flags. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* fix: with `-output-curl-string`, approving, denying, cancelling or revoking an access request prints the decision request instead of the version read. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* security: the worker now picks the proxy handler from the target type and the session input the controller sends, and refuses any session it cannot run with everything enforced. Ssh and kubernetes sessions with session input reach their target only through the worker route. Plain tcp, rdp and ssh sessions are relayed as before. ([#665](https://github.com/paktek123/hadd/issues/665))
* vault: the credential store and library tests now start a Vault 2.2.3 server (test only, no behaviour change). Vault 2.2 is listed as supported only once CI has passed against it (Refs #688).
* kubernetes targets: the controller now accepts the `kubernetes://` session endpoint when it builds the worker session input, so a session on a target with stored TLS trust material is relayed by the kubernetes handler. It used to expect `tcp://` and refused every kubernetes session. The API does not accept the trust material yet (Refs #26, #339).
* event sinks: an OTLP `url` with a query string now posts to `.../v1/logs?query`; the logs path used to be appended inside the query (Refs #54).
* event sinks: a network sink key written next to the `syslog`, `otlp` or `http` block instead of inside it now fails the config load; it used to be ignored (Refs #54).
* event sinks: an OTLP header value holding a control character is now refused at startup instead of dropping every event (Refs #54).
* netguard: an IPv6 address with a zone no longer slips past the blocked address ranges (Refs #90).
* netguard: each address of a destination now gets a share of the dial time, so one unreachable address no longer blocks delivery to the others (Refs #90, #54).
* access requests: the `cancelled` notification is now sent; with the database it was always refused for a missing decision time (Refs #90, #3).
* guardrails: a prefix rule ending in white space (`sudo `) now matches `sudo reboot`; it used to match almost nothing (Refs #88).
* session recording scratch store: a recording marked incomplete no longer keeps quota reserved for writes it can never make (Refs #12).
* cli: `hadd connect` no longer ends on a hangup that the parent asked it to ignore, for example under `nohup` (Refs #398).
* cli: `connect kube` refuses a kubeconfig whose `certificate-authority-data` or `tls-server-name` is not a string (an explicit `null` is refused too); it used to drop the value and fall back to the default trust (Refs #398).
* cli: `session-recordings download -o` no longer destroys an existing file when the download fails, and reports a failed final write (Refs #14).
* access requests: a grant must be written as `ids=...;type=...;actions=...` with each key once; JSON grants, repeated keys and other keys are refused because the audit log could not show them (Refs #3).
* runbooks: create refuses a `scope_id` that is not a scope id, so caller text can no longer reach the audit record (Refs #89).
* runbooks: a name or script path holding a bidirectional or C1 control character is refused (Refs #89).
* runbooks: listing no longer runs one authorization check per definition to find its parent scope (Refs #89).
* access requests: when the API is not registered (for example a notifier cannot be built), approved requests no longer grant anything, since nobody could revoke them (Refs #3).
* docs: a page on referring to targets by alias, with CLI and API examples (Refs #671).
* cli: giving a target alias together with `-id`, `-target-id`, `-target-name` or `-authz-token` is now refused; one of them used to win silently (Refs #671).
* docs: the README lists the HashiCorp Vault releases that CI tests (Vault 2.2.3). A test fails when the README table and `internal/credential/vaultversions/versions.txt` differ. Refs #688, #672.
* worker: a worker with a `bsr` KMS now builds the ssh recording spec provider. Recording is still refused: there is no finalizer, and the controller does not yet send the credential metadata a recording needs. Refs #713.
* security: the worker refuses a session for which the controller sent no session input, instead of relaying `tcp://`, `rdp://` and `ssh://` sessions as plain TCP. Upgrade controllers before workers. (#691)
* worker: add the production ssh recording finalizer (validate, upload, then remove scratch data). The worker does not build it yet, because there is no production bucket source, so recording stays refused. Refs #714.
* cli: the help of `hadd connect` and of the `hadd targets` commands shows how to give a target alias in place of the target id. Refs #671.
* docs: a proposal for where the web UI source lives, with the license of `boundary-ui` at the pinned commit (`docs/rfc/ui-source.md`). Refs #670.
* security: a `policy_engine`, `access_requests` or `notifier` block written inside `controller`, `worker` or `events` now stops startup with an error. Before, it was ignored, so for example no external authorizer ran. Refs #3.
* security: the syslog TLS sink no longer counts a batch as delivered when the collector rejects the connection after the handshake, for example over a missing client certificate. Each TLS batch now waits up to one second for the collector to close. Refs #54.
* security: `hadd access-requests` prints the justification in its own indented section, so a long justification can no longer wrap into a line that looks like the `Grants` section. Refs #3.
* fix: `hadd access-requests` refuses a `-version` that does not fit in 32 bits, or is negative, instead of sending a different number. Refs #3.
* fix: a runbook parameter `regex` that contains a NUL byte is refused as invalid. Before, it passed validation and the database write failed with an internal error. Refs #89.
* security: card number masking no longer leaves the end of a card visible when an unrelated number comes just before it. Refs #87.

## 0.22.3 (2026/12/25)

### Major changes

* cli: register `hadd runbooks list`, which was documented and implemented but not available. (Refs [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #599](https://github.com/paktek123/hadd/pull/599))
* feature: an approved access request can be revoked before it expires (`hadd access-requests revoke`). Refs #18 ([PR #649](https://github.com/paktek123/hadd/pull/649))

### Minor changes and bug fixes

* fix: the `http` event sink no longer retries a batch the collector rejected with a 4xx reply (other than 408 and 429), such as a bad token, matching the `otlp` sink. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #655](https://github.com/paktek123/hadd/pull/655))
* fix: shutdown now reports events a network sink lost before queueing them, such as a syslog message too large for UDP; they were silently left out. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #650](https://github.com/paktek123/hadd/pull/650))
* security: masking audit events report the detector kind, never a rule's replacement text. Refs #87 ([PR #647](https://github.com/paktek123/hadd/pull/647))
* fix: the `http` event sink sends a batch over 8 MiB in several requests instead of dropping all of it, and an unsendable entry no longer takes the rest with it. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #643](https://github.com/paktek123/hadd/pull/643))
* security: runbook descriptions with control or bidirectional override characters are refused, and the CLI strips them when printing. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #635](https://github.com/paktek123/hadd/pull/635))
* feature: a network event sink that is losing events now logs a warning with the count, at most once a minute. Before, the loss was only reported at shutdown. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #620](https://github.com/paktek123/hadd/pull/620))
* fix: the `otlp` event sink no longer drops a whole batch because one event is over 8 KiB. Events up to 512 KiB are sent, large batches are split, and only a larger event is left out. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #614](https://github.com/paktek123/hadd/pull/614))
* fix: shutting down with an unreachable event collector no longer hangs. Network sinks now drain concurrently for at most 10 seconds; what is left is dropped and reported. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #612](https://github.com/paktek123/hadd/pull/612))
* fix: event sinks of type `http` or `otlp` with `format = "hclog-text"` are refused when the configuration loads. They used to load and then drop every event. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #611](https://github.com/paktek123/hadd/pull/611))
* access requests: the controller now runs the expiry sweeper every minute while `access_requests` is enabled, so due requests move to `expired`, the `access-request.expire` audit event is emitted and notifier destinations are told. Before, the sweeper was never started. (Refs [#3](https://github.com/paktek123/hadd/issues/3)) ([PR #588](https://github.com/paktek123/hadd/pull/588))
* worker ssh: fix upstream host key verification failures and refused sessions not being recorded. The event reporter was never installed on the registered ssh handler; it now writes the `ssh_upstream_host_key_verification_failed` and `ssh_session_rejected` events. (Refs [#243](https://github.com/paktek123/hadd/issues/243)) ([PR #589](https://github.com/paktek123/hadd/pull/589))
* access requests: an approved request now contributes grants only when its grants match the hash recorded at approval. The check existed but was never called. (Refs [#3](https://github.com/paktek123/hadd/issues/3)) ([PR #590](https://github.com/paktek123/hadd/pull/590))
* runbooks: fix every update over HTTP (SDK, `hadd runbooks update` and `PATCH`) being refused because of the field mask the HTTP gateway adds; partial updates are still refused. An end-to-end test now covers the definition lifecycle. (Refs [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #598](https://github.com/paktek123/hadd/pull/598))
* api: access request and runbook refusals now return their HTTP status (400, 401, 403, 404 or 409) and message instead of `500 Internal` with the raw gRPC error text. (Refs [#3](https://github.com/paktek123/hadd/issues/3), [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #600](https://github.com/paktek123/hadd/pull/600))
* cli: the help of `hadd access-requests create`, `hadd runbooks`, `hadd runbooks create` and `update` now shows commands that work; the old examples used flags those commands do not have. (Refs [#3](https://github.com/paktek123/hadd/issues/3), [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #601](https://github.com/paktek123/hadd/pull/601))
* access requests and runbooks: `list -filter` (and the `filter` API field) is now applied; it was silently ignored and returned every item. (Refs [#3](https://github.com/paktek123/hadd/issues/3), [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #602](https://github.com/paktek123/hadd/pull/602))
* sdk: reading or listing a runbook whose integer parameter has `min` or `max` no longer fails to decode (affected `hadd runbooks read` and `list`). (Refs [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #603](https://github.com/paktek123/hadd/pull/603))
* sdk: runbook `Create` and `Update` now refuse an item with parameters or a target selector instead of silently dropping them, which removed them on update. (Refs [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #604](https://github.com/paktek123/hadd/pull/604))
* security: the external authorizer now receives `source_ip`, `account_id` and the organization in `scope_ids`. They were empty before, so a policy that denies on them allowed the request. A request with no client address is now refused. Refs [#64](https://github.com/paktek123/hadd/issues/64) ([PR #607](https://github.com/paktek123/hadd/pull/607))
* fix: the external authorizer's deny-only cache (`cache_ttl`) never hit, because the cache key included the request time, so `cache_ttl` had no effect. The key now ignores the request time only, so a time-based policy can keep denying for up to `cache_ttl` (at most 5s). Refs [#64](https://github.com/paktek123/hadd/issues/64) ([PR #608](https://github.com/paktek123/hadd/pull/608))
* security: the worker's SSH host key check refuses a host certificate that names no principals. Before, such a certificate signed by a trusted host CA was accepted for any target. Refs [#362](https://github.com/paktek123/hadd/issues/362) ([PR #609](https://github.com/paktek123/hadd/pull/609))
* fix: a pinned runbook definition whose parameter default breaks the parameter's own rules is refused at create and update, instead of being stored and failing every later run. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #610](https://github.com/paktek123/hadd/pull/610))
* fix: the syslog event sink sends JSON events as valid JSON. It used to double every backslash and turn line breaks into `\x0a`, so collectors could not parse them. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #613](https://github.com/paktek123/hadd/pull/613))
* fix: access requests show who approved or denied them and when. Reading one request never filled `decided_by` or `decided_time`, and listing lost them once a request expired or was revoked. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #615](https://github.com/paktek123/hadd/pull/615))
* fix: the worker's SSH proxy closes the client's channel when the target closes it, so an interactive session no longer hangs on `exit`, and it forwards the target's error output, which was dropped. Refs [#6](https://github.com/paktek123/hadd/issues/6) ([PR #616](https://github.com/paktek123/hadd/pull/616))
* fix: `hadd connect kube` removes its temporary kubeconfig, which holds the token or client key, when the terminal is closed (SIGHUP). Refs [#398](https://github.com/paktek123/hadd/issues/398) ([PR #617](https://github.com/paktek123/hadd/pull/617))
* fix: one slow session recording upload no longer blocks finishing every other recording on the worker. Refs [#12](https://github.com/paktek123/hadd/issues/12) ([PR #618](https://github.com/paktek123/hadd/pull/618))
* fix: finishing a session recording now syncs every recording file to disk before marking it finished, so a power loss cannot leave a finished marker on truncated data. Refs [#12](https://github.com/paktek123/hadd/issues/12) ([PR #619](https://github.com/paktek123/hadd/pull/619))
* security: the runbook script lint checks the `RB_` variables that a run actually exports, and parameters nested in another expansion. Before, an unquoted `$RB_HOST` passed. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #621](https://github.com/paktek123/hadd/pull/621))
* security: masking no longer lets a JSON Web Token longer than the 4 KiB match limit through unmasked when it arrives in several chunks. The stream is stopped instead, as it already was when the token arrived in one piece. Refs [#87](https://github.com/paktek123/hadd/issues/87) ([PR #622](https://github.com/paktek123/hadd/pull/622))
* security: a guardrail deny or review rule is no longer evaded by leading blanks or by putting the command on a later line. Each line, without leading blanks, is checked too. Refs [#88](https://github.com/paktek123/hadd/issues/88) ([PR #623](https://github.com/paktek123/hadd/pull/623))
* fix: notification emails with many or long recipient addresses fold the `To` header, so they no longer exceed the SMTP line limit. Refs [#90](https://github.com/paktek123/hadd/issues/90) ([PR #624](https://github.com/paktek123/hadd/pull/624))
* security: the worker's limit on blocked SSH commands now holds for the whole session. Reconnecting used to start the count again. Refs [#88](https://github.com/paktek123/hadd/issues/88) ([PR #625](https://github.com/paktek123/hadd/pull/625))
* fix: an email notifier `controller_address` with a query, fragment or whitespace is refused at startup; before, it loaded and every email failed. Refs [#90](https://github.com/paktek123/hadd/issues/90) ([PR #629](https://github.com/paktek123/hadd/pull/629))
* fix: approval notifications answered with HTTP 429 or 408 are retried instead of being dropped after one attempt. Refs [#90](https://github.com/paktek123/hadd/issues/90) ([PR #630](https://github.com/paktek123/hadd/pull/630))
* fix: otlp event sink headers that had no effect or broke the request (`Host`, `Content-Type`, `Content-Length`, `Transfer-Encoding`, `Trailer`, `Connection`, or one name in two spellings) are refused at startup. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #631](https://github.com/paktek123/hadd/pull/631))
* security: with `access_requests` absent or disabled, approved access requests no longer grant anything; before, only the API was switched off. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #633](https://github.com/paktek123/hadd/pull/633))
* security: an access request grant containing control or bidirectional override characters is refused, and the CLI strips them, so a requester cannot rewrite what the approver sees. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #634](https://github.com/paktek123/hadd/pull/634))
* security: masking now redacts PGP private key blocks, which passed through before. Refs [#87](https://github.com/paktek123/hadd/issues/87) ([PR #636](https://github.com/paktek123/hadd/pull/636))
* security: a card number, AWS access key or JWT preceded by a terminal colour code is now masked. Refs [#87](https://github.com/paktek123/hadd/issues/87) ([PR #637](https://github.com/paktek123/hadd/pull/637))
* fix: a masking rule replacement that looks like a credential (for example `password=****`) is refused when the rule is compiled; before, it ended the session on the first match. Refs [#87](https://github.com/paktek123/hadd/issues/87) ([PR #638](https://github.com/paktek123/hadd/pull/638))
* fix: the runbook audit event records the commit SHA and parameter names of a create or update. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #639](https://github.com/paktek123/hadd/pull/639))
* fix: an ssh recording now writes the BSR session summary and closes the session before finalisation; without them it could not validate. Refs [#12](https://github.com/paktek123/hadd/issues/12) ([PR #640](https://github.com/paktek123/hadd/pull/640))
* fix: ssh host CA policies work, and a pinned RSA host key is no longer refused on a host that also has other key types. Refs [#362](https://github.com/paktek123/hadd/issues/362) ([PR #641](https://github.com/paktek123/hadd/pull/641))
* security: with `policy_engine` configured, the decision audit event no longer replaces the original `authorize-session` request in the audit log. Refs [#64](https://github.com/paktek123/hadd/issues/64) ([PR #642](https://github.com/paktek123/hadd/pull/642))
* fix: `access-request` grants made by an org role on its child projects are honoured. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #644](https://github.com/paktek123/hadd/pull/644))
* security: access request audit events are written to the audit log, and a request, decision or overlay grant is refused when the record cannot be written. Refs [#3](https://github.com/paktek123/hadd/issues/3) ([PR #645](https://github.com/paktek123/hadd/pull/645))
* fix: worker ssh releases the recording scratch reservation of a session that is never connected to the target, so failed handshakes no longer use up the recording quota. Refs [#12](https://github.com/paktek123/hadd/issues/12) ([PR #646](https://github.com/paktek123/hadd/pull/646))
* fix: converting an ssh recording to asciicast no longer corrupts a character that was split across two data chunks (Refs #14). ([PR #648](https://github.com/paktek123/hadd/pull/648))
* feature: `hadd runbooks read` shows a runbook's parameters and target selector in table output. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #652](https://github.com/paktek123/hadd/pull/652))
* fix: an email refused by the shared cap no longer uses up its destination's rate limit. Refs #90 ([PR #653](https://github.com/paktek123/hadd/pull/653))
* fix: the pinned ssh known_hosts entry uses the plain host key alias for every port, which is what OpenSSH looks up; a `[alias]:port` entry made strict host key checking fail. Not yet used by `connect ssh` (Refs #9). ([PR #654](https://github.com/paktek123/hadd/pull/654))
* security: a guarded ssh session forwards only locale environment variables, so PATH or BASH_ENV cannot change what an allowed command runs. Refs #88 ([PR #656](https://github.com/paktek123/hadd/pull/656))
* fix: the runbook CLI and SDK refuse a 64-character commit SHA before sending, instead of getting `invalid request` from the controller, which accepts 40 characters only. Refs [#89](https://github.com/paktek123/hadd/issues/89) ([PR #657](https://github.com/paktek123/hadd/pull/657))
* security: guardrail rules whose id cannot be written to an audit event are refused, so a block is never left unrecorded. Refs #88 ([PR #659](https://github.com/paktek123/hadd/pull/659))
* security: `session-recordings download` creates new files readable by the owner only, honours `-no-clobber` without a race, removes the partial file when the download fails and no longer loops forever when the default file name cannot be checked (Refs #14). ([PR #660](https://github.com/paktek123/hadd/pull/660))
* fix: the policy engine secret may end with CRLF in a file, and a secret with control characters stops the controller at startup instead of denying every session. Refs #3 ([PR #661](https://github.com/paktek123/hadd/pull/661))
* security: a network event sink with `delivery_guarantee` outside its `http`, `syslog` or `otlp` block is now refused; the key was silently ignored, so `enforced` looked accepted. Refs [#54](https://github.com/paktek123/hadd/issues/54) ([PR #663](https://github.com/paktek123/hadd/pull/663))
* fix: `connect -authz-token` ignores white space around the token, so a token piped on stdin with a trailing newline is accepted (Refs #9). ([PR #664](https://github.com/paktek123/hadd/pull/664))

### Internal

* docs: the Kubernetes target RFC records what is wired on main and the open TLS mismatch between the worker relay and `connect kube`. (Refs [#339](https://github.com/paktek123/hadd/issues/339)) ([PR #592](https://github.com/paktek123/hadd/pull/592))
* docs: the access requests RFC no longer says the API, CLI and controller wiring do not exist. (Refs [#3](https://github.com/paktek123/hadd/issues/3)) ([PR #593](https://github.com/paktek123/hadd/pull/593))
* build: `make protobuild` now injects the struct tags of the access request and runbook protobuf types, so regenerating no longer removes their `gorm` and `class` tags. (Refs [#3](https://github.com/paktek123/hadd/issues/3), [#89](https://github.com/paktek123/hadd/issues/89)) ([PR #594](https://github.com/paktek123/hadd/pull/594))
* controller: the masking and guardrails rule sets a session needs are now decided by `required_for` selectors held in the rule set holder and matched against the stored target id, replacing a stub that required nothing. A reload that names no selector keeps the previous one, and the reload audit event records each selector's scope and target count. No configuration sets a selector yet, so behaviour is unchanged. (Refs [#569](https://github.com/paktek123/hadd/issues/569), [#570](https://github.com/paktek123/hadd/issues/570)) ([PR #584](https://github.com/paktek123/hadd/pull/584))
* controller: add a fail-closed parser that validates masking and guardrail rule stanzas and their `required_for` value. The `masking_rules` and `guardrail_rules` configuration blocks are still refused. (Refs [#411](https://github.com/paktek123/hadd/issues/411)) ([PR #585](https://github.com/paktek123/hadd/pull/585))
* controller: add the count of `required_for` target ids that name no existing target, to be reported when rule sets load. Nothing calls it yet. (Refs [#411](https://github.com/paktek123/hadd/issues/411)) ([PR #587](https://github.com/paktek123/hadd/pull/587))
* worker ssh: recorded sessions are now always masked with the built-in detectors, as the data masking RFC requires, and are refused when masking cannot be audited. Also fix delivered masking rule sets carrying no user id, which refused every such session. (Refs [#87](https://github.com/paktek123/hadd/issues/87)) ([PR #591](https://github.com/paktek123/hadd/pull/591))
* tests: an end-to-end test pins that kubernetes target sessions are still refused and the API server is never dialled; the Kubernetes target RFC records why. (Refs [#339](https://github.com/paktek123/hadd/issues/339), [#26](https://github.com/paktek123/hadd/issues/26)) ([PR #595](https://github.com/paktek123/hadd/pull/595))
* worker: the tcp proxy now refuses a session that carries masking or guardrail rule sets, which it cannot enforce, instead of relaying it unmasked. No configuration delivers rule sets yet. (Refs [#497](https://github.com/paktek123/hadd/issues/497), [#411](https://github.com/paktek123/hadd/issues/411)) ([PR #596](https://github.com/paktek123/hadd/pull/596))
* tests: an end-to-end test drives an access request against a test controller: no session access before approval or while pending, the requester cannot approve, and approval grants the session. (Refs [#3](https://github.com/paktek123/hadd/issues/3)) ([PR #597](https://github.com/paktek123/hadd/pull/597))
* docs: the data masking, guardrails and SSH recording RFCs record that the worker does not yet select the ssh handler. (Refs [#87](https://github.com/paktek123/hadd/issues/87), [#88](https://github.com/paktek123/hadd/issues/88), [#2](https://github.com/paktek123/hadd/issues/2)) ([PR #605](https://github.com/paktek123/hadd/pull/605))
* docs: the event sinks page no longer lists internal packages and ends with its
  limits, as the other feature pages do. ([PR #606](https://github.com/paktek123/hadd/pull/606))
* security: the worker's kubernetes relay copies raw bytes and no longer opens its own TLS connection to the API server, so it never sees the client's credentials or API traffic. No worker selects the handler yet. Refs [#26](https://github.com/paktek123/hadd/issues/26) ([PR #627](https://github.com/paktek123/hadd/pull/627))
* worker: add the fail-closed rule that will pick the proxy handler from the session input, endpoint and rule sets. Nothing calls it yet. Refs [#411](https://github.com/paktek123/hadd/issues/411) ([PR #628](https://github.com/paktek123/hadd/pull/628))
* security: the worker ssh proxy refuses a rule set it cannot evaluate instead of silently dropping principal, scope or role rules. Refs #497 ([PR #651](https://github.com/paktek123/hadd/pull/651))
* worker ssh: the session input decoder refuses an upstream address with no host or without a numeric port from 1 to 65535, as the controller's builder already does (Refs #6). ([PR #662](https://github.com/paktek123/hadd/pull/662))
  limits, as the other feature pages do.
* security: the external authorizer now receives `source_ip`, `account_id` and the organization in `scope_ids`. They were empty before, so a policy that denies on them allowed the request. A request with no client address is now refused. Refs [#64](https://github.com/paktek123/hadd/issues/64)
* fix: the external authorizer's deny-only cache (`cache_ttl`) never hit, because the cache key included the request time, so `cache_ttl` had no effect. The key now ignores the request time only, so a time-based policy can keep denying for up to `cache_ttl` (at most 5s). Refs [#64](https://github.com/paktek123/hadd/issues/64)
* security: the worker's SSH host key check refuses a host certificate that names no principals. Before, such a certificate signed by a trusted host CA was accepted for any target. Refs [#362](https://github.com/paktek123/hadd/issues/362)
* fix: a pinned runbook definition whose parameter default breaks the parameter's own rules is refused at create and update, instead of being stored and failing every later run. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* fix: the syslog event sink sends JSON events as valid JSON. It used to double every backslash and turn line breaks into `\x0a`, so collectors could not parse them. Refs [#54](https://github.com/paktek123/hadd/issues/54)
* fix: access requests show who approved or denied them and when. Reading one request never filled `decided_by` or `decided_time`, and listing lost them once a request expired or was revoked. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* fix: the worker's SSH proxy closes the client's channel when the target closes it, so an interactive session no longer hangs on `exit`, and it forwards the target's error output, which was dropped. Refs [#6](https://github.com/paktek123/hadd/issues/6)
* fix: `hadd connect kube` removes its temporary kubeconfig, which holds the token or client key, when the terminal is closed (SIGHUP). Refs [#398](https://github.com/paktek123/hadd/issues/398)
* fix: one slow session recording upload no longer blocks finishing every other recording on the worker. Refs [#12](https://github.com/paktek123/hadd/issues/12)
* fix: finishing a session recording now syncs every recording file to disk before marking it finished, so a power loss cannot leave a finished marker on truncated data. Refs [#12](https://github.com/paktek123/hadd/issues/12)
* security: the runbook script lint checks the `RB_` variables that a run actually exports, and parameters nested in another expansion. Before, an unquoted `$RB_HOST` passed. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* security: masking no longer lets a JSON Web Token longer than the 4 KiB match limit through unmasked when it arrives in several chunks. The stream is stopped instead, as it already was when the token arrived in one piece. Refs [#87](https://github.com/paktek123/hadd/issues/87)
* security: a guardrail deny or review rule is no longer evaded by leading blanks or by putting the command on a later line. Each line, without leading blanks, is checked too. Refs [#88](https://github.com/paktek123/hadd/issues/88)
* fix: notification emails with many or long recipient addresses fold the `To` header, so they no longer exceed the SMTP line limit. Refs [#90](https://github.com/paktek123/hadd/issues/90)
* security: the worker's limit on blocked SSH commands now holds for the whole session. Reconnecting used to start the count again. Refs [#88](https://github.com/paktek123/hadd/issues/88)
* security: the worker's kubernetes relay copies raw bytes and no longer opens its own TLS connection to the API server, so it never sees the client's credentials or API traffic. No worker selects the handler yet. Refs [#26](https://github.com/paktek123/hadd/issues/26)
* worker: add the fail-closed rule that will pick the proxy handler from the session input, endpoint and rule sets. Nothing calls it yet. Refs [#411](https://github.com/paktek123/hadd/issues/411)
* fix: an email notifier `controller_address` with a query, fragment or whitespace is refused at startup; before, it loaded and every email failed. Refs [#90](https://github.com/paktek123/hadd/issues/90)
* fix: approval notifications answered with HTTP 429 or 408 are retried instead of being dropped after one attempt. Refs [#90](https://github.com/paktek123/hadd/issues/90)
* fix: otlp event sink headers that had no effect or broke the request (`Host`, `Content-Type`, `Content-Length`, `Transfer-Encoding`, `Trailer`, `Connection`, or one name in two spellings) are refused at startup. Refs [#54](https://github.com/paktek123/hadd/issues/54)
* security: with `access_requests` absent or disabled, approved access requests no longer grant anything; before, only the API was switched off. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* security: an access request grant containing control or bidirectional override characters is refused, and the CLI strips them, so a requester cannot rewrite what the approver sees. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* security: masking now redacts PGP private key blocks, which passed through before. Refs [#87](https://github.com/paktek123/hadd/issues/87)
* security: a card number, AWS access key or JWT preceded by a terminal colour code is now masked. Refs [#87](https://github.com/paktek123/hadd/issues/87)
* fix: a masking rule replacement that looks like a credential (for example `password=****`) is refused when the rule is compiled; before, it ended the session on the first match. Refs [#87](https://github.com/paktek123/hadd/issues/87)
* fix: the runbook audit event records the commit SHA and parameter names of a create or update. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* fix: an ssh recording now writes the BSR session summary and closes the session before finalisation; without them it could not validate. Refs [#12](https://github.com/paktek123/hadd/issues/12)
* fix: ssh host CA policies work, and a pinned RSA host key is no longer refused on a host that also has other key types. Refs [#362](https://github.com/paktek123/hadd/issues/362)
* security: with `policy_engine` configured, the decision audit event no longer replaces the original `authorize-session` request in the audit log. Refs [#64](https://github.com/paktek123/hadd/issues/64)
* fix: `access-request` grants made by an org role on its child projects are honoured. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* security: access request audit events are written to the audit log, and a request, decision or overlay grant is refused when the record cannot be written. Refs [#3](https://github.com/paktek123/hadd/issues/3)
* fix: worker ssh releases the recording scratch reservation of a session that is never connected to the target, so failed handshakes no longer use up the recording quota. Refs [#12](https://github.com/paktek123/hadd/issues/12)

* fix: converting an ssh recording to asciicast no longer corrupts a character that was split across two data chunks (Refs #14).
* feature: an approved access request can be revoked before it expires (`hadd access-requests revoke`). Refs #18
* security: the worker ssh proxy refuses a rule set it cannot evaluate instead of silently dropping principal, scope or role rules. Refs #497
* feature: `hadd runbooks read` shows a runbook's parameters and target selector in table output. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* fix: an email refused by the shared cap no longer uses up its destination's rate limit. Refs #90

* fix: the pinned ssh known_hosts entry uses the plain host key alias for every port, which is what OpenSSH looks up; a `[alias]:port` entry made strict host key checking fail. Not yet used by `connect ssh` (Refs #9).
* security: a guarded ssh session forwards only locale environment variables, so PATH or BASH_ENV cannot change what an allowed command runs. Refs #88
* fix: the runbook CLI and SDK refuse a 64-character commit SHA before sending, instead of getting `invalid request` from the controller, which accepts 40 characters only. Refs [#89](https://github.com/paktek123/hadd/issues/89)
* security: guardrail rules whose id cannot be written to an audit event are refused, so a block is never left unrecorded. Refs #88

* security: `session-recordings download` creates new files readable by the owner only, honours `-no-clobber` without a race, removes the partial file when the download fails and no longer loops forever when the default file name cannot be checked (Refs #14).
* fix: the policy engine secret may end with CRLF in a file, and a secret with control characters stops the controller at startup instead of denying every session. Refs #3

* worker ssh: the session input decoder refuses an upstream address with no host or without a numeric port from 1 to 65535, as the controller's builder already does (Refs #6).
* security: a network event sink with `delivery_guarantee` outside its `http`, `syslog` or `otlp` block is now refused; the key was silently ignored, so `enforced` looked accepted. Refs [#54](https://github.com/paktek123/hadd/issues/54)

* fix: `connect -authz-token` ignores white space around the token, so a token piped on stdin with a trailing newline is accepted (Refs #9).
* worker ssh recording: a second recorded connection of one session is now
  refused. Its recording was never uploaded although the worker reported it as
  uploaded. Refs [#12](https://github.com/paktek123/hadd/issues/12)
* runbooks: the Go SDK sends parameters and a target selector on `Create` and
  `Update` instead of refusing them, and `hadd runbooks update` keeps the ones a
  runbook has. Refs [#89](https://github.com/paktek123/hadd/issues/89)

## 0.22.2 (2026/12/23)

### Major changes

None.

### Minor changes and bug fixes

* docs: `docs/access-requests.md` rewritten to the documentation standard: business case, use cases, CLI examples for every command, refusals, configuration reference, security and audit, limits; the status banner and the "Not yet available" section are removed. (Refs #18) ([PR #562](https://github.com/paktek123/hadd/pull/562))
* docs: `docs/policy-engine.md` rewritten to the documentation standard: business case, use cases, request and response format, refusals, walk-through, configuration reference, security and audit, limits. ([PR #564](https://github.com/paktek123/hadd/pull/564))
* docs: `docs/notifier.md` rewritten to the documentation standard: business case, use cases, examples for webhook, slack, teams and email, refusals, configuration reference, security and audit, limits; the status paragraph is removed. (Refs #90, #346) ([PR #563](https://github.com/paktek123/hadd/pull/563))
* docs: `docs/event-sinks.md` brought up to the documentation standard: business case, use cases, examples for the `http`, `syslog` and `otlp` sinks with the exact refusal texts, a configuration reference and security and limits sections; the stale "still to come" and "not yet supported" notes were removed (Refs #54, #431). ([PR #568](https://github.com/paktek123/hadd/pull/568))
* docs: add Datadog and Elastic recipes (through an OpenTelemetry Collector) to `docs/event-sinks.md`. Refs #57. ([PR #578](https://github.com/paktek123/hadd/pull/578))
* cli: the help examples of `hadd runbooks` and `hadd access-requests` show ids with their prefix (`rb_`, `ar_`) instead of `_1234567890`. Refs #89. ([PR #580](https://github.com/paktek123/hadd/pull/580))
* cli: `hadd runbooks update` no longer refuses every runbook. The controller always returns a `selector` object, and the command treated an empty one as a selector it could not preserve. Refs #89. ([PR #574](https://github.com/paktek123/hadd/pull/574))
* docs: `docs/runbooks.md` rewritten to the documentation standard (business case, use cases, examples, refusals, limits); the status banner and "Not yet available" section are gone, and the example that used the unsupported `bash` interpreter is fixed. Refs #89. ([PR #574](https://github.com/paktek123/hadd/pull/574))

### Internal

* docs: `docs/release-process.md` states that each release tracker counts only its own kind of change: the major tracker only major changes, the minor tracker only minor changes and bug fixes. ([PR #548](https://github.com/paktek123/hadd/pull/548))
* worker ssh: tests that the masking and guardrails inputs built from a delivered rule set are a snapshot, unaffected by a later change to the delivered set (test only, no behaviour change). Refs #408, #409. ([PR #555](https://github.com/paktek123/hadd/pull/555))
* kubernetes: a contract test pins that the controller session input builder output is accepted by the worker decoder and `kube.New`, and that builder refusals never reach the decoder (test only, no behaviour change). (Refs #339, #397) ([PR #554](https://github.com/paktek123/hadd/pull/554))
* worker ssh: the user id the controller reports in LookupSession is handed to the ssh handler (`proxy.WithSessionPrincipalId`) and used as the guardrails principal for a delivered guardrails rule set; an unknown (empty) principal still refuses. Nothing delivers rule sets yet, so nothing is enabled. (Refs #497) ([PR #553](https://github.com/paktek123/hadd/pull/553))
* worker service: `NewProtocolContextDispatcher` picks the per-protocol `getProtocolContext` hook by the stored target subtype; tcp and rdp keep an empty context, and an unknown subtype, a lookup error or a missing lookup refuses with a fixed text (installing the ssh hook directly would refuse tcp sessions). Nothing installs it yet, so nothing is enabled. (Refs #347) ([PR #552](https://github.com/paktek123/hadd/pull/552))
* rule sets: `rulesource.WireCompiler` is a `Compiler` for the masking and guardrails wire encodings: bounded strict decode, refuses empty or invalid sources with a fixed error that carries no rule text, and returns the canonical bytes with the hash the worker recomputes. No config stanza feeds a holder yet, so nothing is enabled. (Refs #410) ([PR #551](https://github.com/paktek123/hadd/pull/551))
* ssh: `NewSshTargetLookup` implements the ssh target lookup used by the `getProtocolContext` hook from a stored-target source: injection/recording state and the host key policy come only from the stored target, and any source error or non-ssh target refuses with a fixed text. Nothing installs it yet, so nothing is enabled. (Refs #347) ([PR #550](https://github.com/paktek123/hadd/pull/550))
* kubernetes: `NewKubernetesProtocolContext` builds the `getProtocolContext` hook for kubernetes targets from a lookup of the stored target (CA, server name and address only from the stored target; fixed id-free refusal when trust material is missing or invalid). It is not wired into the worker service yet, so nothing is enabled. (Refs #397) ([PR #549](https://github.com/paktek123/hadd/pull/549))
* docs: removed the "What is merged" and "Rules the feature keeps" sections from the feature pages under `docs/`. ([PR #556](https://github.com/paktek123/hadd/pull/556))
* docs: removed `docs/data-masking.md` and `docs/guardrails.md`, which only said the features are not configurable yet. The designs stay in `docs/rfc/data-masking.md` and `docs/rfc/guardrails.md`; the pages come back when rules can be configured. ([PR #557](https://github.com/paktek123/hadd/pull/557))
* docs: removed the `kubernetes-target`, `ssh-credential-injection` and `ssh-session-recording` pages, which had no CLI, API, SDK or UI example (their designs are in `docs/rfc`), and moved `ssh-host-key-policy` to `docs/rfc/` (it had no RFC). ([PR #558](https://github.com/paktek123/hadd/pull/558))
* storage: `plugin.Repository.LookupStorageBucket` reads a storage bucket by id and `LookupStorageBucketSecret` returns its decrypted secret through the scope database KMS wrapper as a redacting `BucketSecret` value; unknown bucket, missing secret and decrypt failure return fixed errors naming only the bucket id. Nothing new is configurable: targets still reject `storage_bucket_id`. (Refs #560) ([PR #561](https://github.com/paktek123/hadd/pull/561))
* controller: `LookupSession` now sets `recording_bucket` through a seam (`sessionRecordingBucketFn`) whose default returns nothing, so the response is unchanged. The real source is wired once targets can require recording; errors are fixed and carry no bucket or secret text. Refs #528. ([PR #567](https://github.com/paktek123/hadd/pull/567))
* worker: tests that each ssh session snapshots its own masking rule set (a later session with a different set does not change a running one) and that a refused set leaves no hash or rule data in the error (test only, no behaviour change). Refs #497. ([PR #566](https://github.com/paktek123/hadd/pull/566))
* controller: add a repository-backed `recordingBucketSource` (`internal/daemon/cluster/handlers/recording_bucket_repo_source.go`) that reads the storage bucket, the requesting worker's credential state and the KMS-decrypted secret. Nothing calls it yet, so no behaviour changes and targets still reject `storage_bucket_id`. Refs #528. ([PR #565](https://github.com/paktek123/hadd/pull/565))
* controller: add `rulesource.Holder.ReloadAudited`, a reload that publishes a new rule snapshot only after an audit event (actor, rule ids and set hashes, no rule text) is accepted. Nothing calls it yet. Refs #411. ([PR #579](https://github.com/paktek123/hadd/pull/579))
* controller: the worker service takes its session rule set source from a holder installed by the controller instead of a stub. No holder is built yet (the `masking_rules` and `guardrail_rules` stanzas are still refused), so behaviour is unchanged. Refs #570. ([PR #573](https://github.com/paktek123/hadd/pull/573))
* controller: add `rulesource.RequiredFor`, the validated `required_for` selector (`all-targets` or an exact list of target ids; every other form is refused). Configuration still refuses the `masking_rules` and `guardrail_rules` stanzas, so no behaviour changes. Closes #571. ([PR #572](https://github.com/paktek123/hadd/pull/572))
* docs: add an implementation status section to the kubernetes target and ssh session recording RFCs, which said nothing was merged (Refs #339, #2). ([PR #582](https://github.com/paktek123/hadd/pull/582))
* docs: correct the masking and guardrails rule set delivery status in the RFCs: the worker ssh handler now applies delivered sets, and no session receives one yet (Refs #497). ([PR #581](https://github.com/paktek123/hadd/pull/581))
* controller: `AuthorizeConnection` now reads the stored target of an ssh session. A target with credential injection or recording on gets the ssh session input with its host key policy, or the connection is refused. Other ssh targets and all other target types are unchanged. Refs #347. ([PR #575](https://github.com/paktek123/hadd/pull/575))
* controller: `LookupSession` now reads the recording bucket from stored state for the session's assigned worker, only when the target requires recording and the bucket's write state is OK. No target accepts `enable_session_recording` yet, so responses are unchanged. Closes #528. ([PR #576](https://github.com/paktek123/hadd/pull/576))
* controller: `AuthorizeConnection` now builds the kubernetes session input for a kubernetes target from the stored target. Without a valid stored CA and TLS server name the connection is refused; the worker already refused such a session. Closes #397. ([PR #577](https://github.com/paktek123/hadd/pull/577))

## 0.22.1 (2026/12/18)

### Major changes

* event sinks: the `otlp` sink now delivers events end to end. `internal/event/otlpsink` and `netsink.NewOTLP` post batches to `<url>/v1/logs` and are registered through the network sink factory, so an `otlp` sink stanza is accepted and sends events. (The 0.22.0 notes already described this, but the code merged after the 0.22.0 release commit.) ([PR #460](https://github.com/paktek123/hadd/pull/460))

### Minor changes and bug fixes

* access requests: fix every approval being refused with "forbidden" because the approver's grants were never loaded. An approver needs the explicit approve grant and must hold what is requested, either as the same grant or through broader permissions on the named resources (Refs #322). ([PR #487](https://github.com/paktek123/hadd/pull/487))
* docs: `docs/event-sinks.md` describes the `otlp` sink (https only, secret-reference headers, batch size, timeout, best-effort delivery, `<url>/v1/logs`) with an example collector receiver and an example stanza. Documents only options that the code enforces (Refs #432). ([PR #461](https://github.com/paktek123/hadd/pull/461))
* **Breaking:** the CLI binary is now named `hadd` instead of `boundary`, in local builds, release zips and the dev Docker image, and the CLI help uses the new name. Update scripts, service files and shell completion that call `boundary`. Environment variables are renamed from `BOUNDARY_*` to `HADD_*`; old names are no longer read and the CLI warns when one is set. The saved token name changes, so authenticate again after upgrading, and the client cache directory is now `~/.hadd`. The command directory is `cmd/hadd`. Test and end-to-end variables are renamed the same way, and the UI nonce placeholder is `__HADD_CSP_NONCE__` (the upstream one is still accepted). Configuration file syntax is unchanged. ([PR #489](https://github.com/paktek123/hadd/pull/489))
* **Breaking:** the database table `boundary_schema_version` is now `hadd_schema_version`. A database initialized with the old name is not recognized: initialize a new database, or rename the table and re-create the `log_migration` function by hand. The Go test database helpers (`testing/dbtest`) now use the user, password and database `hadd` and the template `hadd_template`.
* notifier: the `notifier` stanza accepts an optional `events` allow-list (requested, approved, denied, expired, cancelled), validated at startup and enforced per destination by the fan-out kind filter; an unknown, duplicate or empty list stops startup (Refs #475). ([PR #500](https://github.com/paktek123/hadd/pull/500))
* **Breaking for Go importers:** the Go module is now `github.com/paktek123/hadd`, and the API client module is `github.com/paktek123/hadd/api`. The `sdk` module keeps `github.com/hashicorp/boundary/sdk`, because the external host and storage plugin libraries import it. ([PR #491](https://github.com/paktek123/hadd/pull/491))
* cli: `boundary connect kube` refuses a session for a `kubernetes` target that carries no usable brokered json credential instead of falling back to bare `--server` flags (Refs #398) ([PR #526](https://github.com/paktek123/hadd/pull/526))

### Internal

* docs: de-duplicate and correct the kubernetes target status page against main (Refs #339). ([PR #505](https://github.com/paktek123/hadd/pull/505))
* ssh targets: add the optional `host_key_policy_keys` and `host_key_policy_cas` attributes to the API proto and SDK options; the handler refuses both with a fixed "not yet supported" error until validation and storage land (Refs #444, #364). ([PR #508](https://github.com/paktek123/hadd/pull/508))
* ssh host key policy: add `SshPolicyFromTarget`, which reads the injection/recording state and the stored host key policy from a looked-up ssh target with the same fail-closed rules as the authorization gate (an unreadable policy is empty, never skipped). Not called yet, so nothing is enabled by it (Refs #347). ([PR #525](https://github.com/paktek123/hadd/pull/525))
* ssh host key policy: add `hostkeypolicy.EmitChange`, which writes the fingerprints-only audit event for a policy change through the event system (nothing is written for an unchanged policy; a write failure is returned). Not called by the API handler yet, so no event is emitted today (Refs #446). ([PR #524](https://github.com/paktek123/hadd/pull/524))
* docs: list the merged worker rule set builders (`MaskingInputFromRuleSets`, `GuardrailsInputFromRuleSets`) on the data masking and guardrails pages and state that nothing calls them yet (Refs #408, #409). ([PR #523](https://github.com/paktek123/hadd/pull/523))
* recording: add `RecordingBucketCredentialAllowed`, a fail-closed pure decision for when `LookupSession` may hand a worker its session recording bucket credential (target requires recording, session active, requesting worker is the session's worker, bucket write permission OK). Not called from `LookupSession` yet, so nothing is enabled by it (Refs #365). ([PR #521](https://github.com/paktek123/hadd/pull/521))
* ssh host key policy: add `hostkeypolicy.RequireForFeatures`, the pure mandatory-policy rule (a valid pinned key or host CA is required when credential injection or recording is enabled; no trust-on-first-use). Not called by the API handler yet, so nothing is enforced by it today (Refs #445). ([PR #522](https://github.com/paktek123/hadd/pull/522))
* ssh host key policy: add `NewSshProtocolContext`, a fail-closed `getProtocolContext` hook builder that encodes the stored host key policy of an ssh target as `SshSessionInput`, with the connection id bound from the connection just created. Not wired into the worker service yet, so nothing is enabled by it (Refs #347, #519). ([PR #520](https://github.com/paktek123/hadd/pull/520))
* docs: remove stale and duplicated rows from the access requests page building-blocks table (Refs #18). ([PR #517](https://github.com/paktek123/hadd/pull/517))
* docs: remove a duplicated worker authentication library section from the ssh credential injection page (Refs #9). ([PR #516](https://github.com/paktek123/hadd/pull/516))
* docs: remove a stale duplicate status block from the kubernetes target page (Refs #339). ([PR #515](https://github.com/paktek123/hadd/pull/515))
* docs: remove a stale duplicate row about the session bucket source from the ssh session recording page (Refs #348). ([PR #514](https://github.com/paktek123/hadd/pull/514))
* event sinks: tests through the real sink queue show the OTLP sink retries a 5xx, drops a 4xx without retry with a counted drop, and never blocks `Enqueue` when the collector hangs (Refs #452). ([PR #512](https://github.com/paktek123/hadd/pull/512))
* kubernetes targets: recreate the `target_all_subtypes` view (migration 124) and the target lookup queries so the stored `ca_certificate` and `tls_server_name` read back through the repository; they were stored but a lookup returned them empty. The API still refuses both attributes, so nothing new is accepted. Refs #405. ([PR #509](https://github.com/paktek123/hadd/pull/509))
* kubernetes target: add `BuildSessionInput` in the controller kubernetes handler package, which builds the `KubernetesSessionInput` from the target's stored CA and server name only and fails closed on anything missing or invalid (Refs #397). Nothing calls it from AuthorizeSession yet. ([PR #504](https://github.com/paktek123/hadd/pull/504))
* worker ssh: the registered ssh handler now builds masking and guardrails input from a `SessionRuleSets` handed to it through the new `proxy.WithSessionRuleSets` option, verifying every delivered set and refusing the session on a bad one (Refs #497). Nothing selects the ssh handler or delivers rule sets yet, so no behaviour changes for existing sessions. ([PR #503](https://github.com/paktek123/hadd/pull/503))
* notifier: add `sender.SMTPClient` (`internal/notify/sender/smtp_client.go`), a library that sends one message over implicit TLS or STARTTLS through the guarded dialer (TLS 1.2+, system roots, hostname verified, AUTH PLAIN only after TLS, bounded server output, 15 s timeout, fixed-reason errors). No caller yet and `type = "email"` stays rejected (Refs #493). ([PR #502](https://github.com/paktek123/hadd/pull/502))
* notifier: add `sender.NewEmailLimiter` (`internal/notify/sender/email_limit.go`), a per-destination token bucket (30/min, burst 10, excess dropped) and failure reporting (3 consecutive failures, then at most one event per 10 minutes, carrying only a destination index and recipient count) around a future email sender. Library only; `type = "email"` stays rejected (Refs #495). ([PR #501](https://github.com/paktek123/hadd/pull/501))
* notifier: add `sender.BuildEmailMessage` (`internal/notify/sender/email_message.go`), a library that renders the fixed per-kind email from compiled-in templates (kind, validated request id and a link built from the configured controller address only; 4 KiB cap). Nothing sends mail yet and `type = "email"` stays rejected (Refs #494). ([PR #499](https://github.com/paktek123/hadd/pull/499))
* notifier: add `sender.EmailConfig` and `Validate` (`internal/notify/sender/email_config.go`), the validated settings of a future email destination (tls_mode implicit or starttls only, bare addr-spec from/to, password only as an env:// or absolute file:// reference). Nothing sends mail yet and `type = "email"` is still rejected in the notifier stanza (Refs #492). ([PR #498](https://github.com/paktek123/hadd/pull/498))
* docs: the README uses the `hadd` name, lists what differs from Boundary CE and links the pages for the added features, and uses a new logo, `hadd.png` (the README pointed at a file that did not exist). The project name is now `hadd` everywhere: the copyright header of fork-written files is `// Copyright hadd contributors 2026` (previously `Boundary Unlimited contributors`), as is the copyright line of `LICENSES/MIT.txt`, and the changelog section is `## Unreleased (hadd)`. Links to this repository's issues and pull requests in the changelog use the `paktek123/hadd` address. ([PR #529](https://github.com/paktek123/hadd/pull/529)) ([PR #530](https://github.com/paktek123/hadd/pull/530))
* worker: add `NewSessionLookupFunc`, an adapter from the controller session client to the recording bucket lookup. It always names the requesting worker and replaces any controller error with a fixed one. Nothing calls it yet, so no behaviour changes. Refs #455. ([PR #511](https://github.com/paktek123/hadd/pull/511))
* fix: the worker ssh rule set wiring (`internal/daemon/worker/proxy/ssh/session_rulesets.go`) and the kubernetes session input (`internal/daemon/controller/handlers/targets/kubernetes/session_input.go`) imported `github.com/hashicorp/boundary/internal/...` after the module rename, so those packages did not build. They now import `github.com/paktek123/hadd/internal/...` (Refs #497, #397). ([PR #532](https://github.com/paktek123/hadd/pull/532))
* kubernetes targets: test that `CreateTarget` stores validated `ca_certificate` and `tls_server_name` and refuses unvalidated trust material on write (test only, no behaviour change). Refs #405. ([PR #510](https://github.com/paktek123/hadd/pull/510))
* docs: a documentation site built with MkDocs Material from the pages under `docs/` (`mkdocs.yml`, `docs-site/`). The design documents under `docs/rfc` are not published: the build removes the links to them and fails if one is left. The GitHub Pages workflow is not part of this change because the push token cannot change workflow files; it is in the pull request description. The README links to the site. ([PR #535](https://github.com/paktek123/hadd/pull/535))
* docs: the release process has two trackers, `Release tracker: major` (3 major changes make a major release, `0.22.0` to `0.23.0`) and `Release tracker: minor` (5 minor changes or bug fixes make a minor release, `0.22.0` to `0.22.1`). If both thresholds are met the major release is made. The release manager routine follows this. ([PR #536](https://github.com/paktek123/hadd/pull/536))
* docs: the delivery-status tables in `docs/data-masking.md` and `docs/guardrails.md` now say that the ssh handler applies delivered rule sets through `applySessionRuleSets` while nothing delivers or passes a set yet (documentation only). Refs #497. ([PR #540](https://github.com/paktek123/hadd/pull/540))
* worker: the proxy handler now receives the `session_rule_sets` delivered in LookupSession (`Session.GetSessionRuleSets` returns a snapshot copy, passed with `proxy.WithSessionRuleSets`), so the ssh handler can apply them. The controller does not deliver any yet, so no behaviour changes. Refs #497. ([PR #539](https://github.com/paktek123/hadd/pull/539))
* worker: add `NewControllerBucketSource`, which composes the session lookup client, the LookupSession bucket lookup and an opener into a `RecordingBucketSource` (secret held in the redacting ref and zeroed after open, fail closed). Nothing installs it yet, so no behaviour changes. Refs #455. ([PR #538](https://github.com/paktek123/hadd/pull/538))
* controller: add `recordingBucketForWorker`, a fake-driven assembler that consults `RecordingBucketCredentialAllowed` first and reads the bucket secret from a source only when allowed, failing closed with fixed error text. Nothing calls it yet, so no behaviour changes. Refs #527, #365. ([PR #537](https://github.com/paktek123/hadd/pull/537))
* worker ssh: the session input decoder accepts a private key (and optional passphrase) as the injected credential, in place of a password, via new fields on the worker-internal `SshInjectedCredential` message (Refs #7). Exactly one of password or key is required; the controller does not send keys yet, so no behaviour changes for existing sessions. The decoded message no longer keeps the key or passphrase, whether the credential is accepted or refused. `make proto` now runs `protoc-go-inject-tag` on `ssh_session_input.pb.go`, so the `class:"secret"` redaction tags on the injected credential survive a regeneration, and a test pins them.
* ssh targets: add the optional `host_key_policy_keys` and `host_key_policy_cas` attributes to the API proto and SDK options; the handler refuses both with a fixed "not yet supported" error until validation and storage land (Refs #444, #364).
* ssh host key policy: add `SshPolicyFromTarget`, which reads the injection/recording state and the stored host key policy from a looked-up ssh target with the same fail-closed rules as the authorization gate (an unreadable policy is empty, never skipped). Not called yet, so nothing is enabled by it (Refs #347).
* ssh host key policy: add `hostkeypolicy.EmitChange`, which writes the fingerprints-only audit event for a policy change through the event system (nothing is written for an unchanged policy; a write failure is returned). Not called by the API handler yet, so no event is emitted today (Refs #446).
* docs: list the merged worker rule set builders (`MaskingInputFromRuleSets`, `GuardrailsInputFromRuleSets`) on the data masking and guardrails pages and state that nothing calls them yet (Refs #408, #409).
* recording: add `RecordingBucketCredentialAllowed`, a fail-closed pure decision for when `LookupSession` may hand a worker its session recording bucket credential (target requires recording, session active, requesting worker is the session's worker, bucket write permission OK). Not called from `LookupSession` yet, so nothing is enabled by it (Refs #365).
* ssh host key policy: add `hostkeypolicy.RequireForFeatures`, the pure mandatory-policy rule (a valid pinned key or host CA is required when credential injection or recording is enabled; no trust-on-first-use). Not called by the API handler yet, so nothing is enforced by it today (Refs #445).
* ssh host key policy: add `NewSshProtocolContext`, a fail-closed `getProtocolContext` hook builder that encodes the stored host key policy of an ssh target as `SshSessionInput`, with the connection id bound from the connection just created. Not wired into the worker service yet, so nothing is enabled by it (Refs #347, #519).
* docs: remove stale and duplicated rows from the access requests page building-blocks table (Refs #18).
* docs: remove a duplicated worker authentication library section from the ssh credential injection page (Refs #9).
* docs: remove a stale duplicate status block from the kubernetes target page (Refs #339).
* docs: remove a stale duplicate row about the session bucket source from the ssh session recording page (Refs #348).
* event sinks: tests through the real sink queue show the OTLP sink retries a 5xx, drops a 4xx without retry with a counted drop, and never blocks `Enqueue` when the collector hangs (Refs #452).
* kubernetes targets: recreate the `target_all_subtypes` view (migration 124) and the target lookup queries so the stored `ca_certificate` and `tls_server_name` read back through the repository; they were stored but a lookup returned them empty. The API still refuses both attributes, so nothing new is accepted. Refs #405.
* kubernetes target: add `BuildSessionInput` in the controller kubernetes handler package, which builds the `KubernetesSessionInput` from the target's stored CA and server name only and fails closed on anything missing or invalid (Refs #397). Nothing calls it from AuthorizeSession yet.
* worker ssh: the registered ssh handler now builds masking and guardrails input from a `SessionRuleSets` handed to it through the new `proxy.WithSessionRuleSets` option, verifying every delivered set and refusing the session on a bad one (Refs #497). Nothing selects the ssh handler or delivers rule sets yet, so no behaviour changes for existing sessions.
* notifier: add `sender.SMTPClient` (`internal/notify/sender/smtp_client.go`), a library that sends one message over implicit TLS or STARTTLS through the guarded dialer (TLS 1.2+, system roots, hostname verified, AUTH PLAIN only after TLS, bounded server output, 15 s timeout, fixed-reason errors). No caller yet and `type = "email"` stays rejected (Refs #493).
* notifier: add `sender.NewEmailLimiter` (`internal/notify/sender/email_limit.go`), a per-destination token bucket (30/min, burst 10, excess dropped) and failure reporting (3 consecutive failures, then at most one event per 10 minutes, carrying only a destination index and recipient count) around a future email sender. Library only; `type = "email"` stays rejected (Refs #495).
* notifier: the `notifier` stanza accepts an optional `events` allow-list (requested, approved, denied, expired, cancelled), validated at startup and enforced per destination by the fan-out kind filter; an unknown, duplicate or empty list stops startup (Refs #475).
* notifier: add `sender.BuildEmailMessage` (`internal/notify/sender/email_message.go`), a library that renders the fixed per-kind email from compiled-in templates (kind, validated request id and a link built from the configured controller address only; 4 KiB cap). Nothing sends mail yet and `type = "email"` stays rejected (Refs #494).
* notifier: add `sender.EmailConfig` and `Validate` (`internal/notify/sender/email_config.go`), the validated settings of a future email destination (tls_mode implicit or starttls only, bare addr-spec from/to, password only as an env:// or absolute file:// reference). Nothing sends mail yet and `type = "email"` is still rejected in the notifier stanza (Refs #492).
* **Breaking for Go importers:** the Go module is now `github.com/paktek123/hadd`, and the API client module is `github.com/paktek123/hadd/api`. The `sdk` module keeps `github.com/hashicorp/boundary/sdk`, because the external host and storage plugin libraries import it.
* docs: the README uses the `hadd` name, lists what differs from Boundary CE and links the pages for the added features, and uses a new logo, `hadd.png` (the README pointed at a file that did not exist). The project name is now `hadd` everywhere: the copyright header of fork-written files is `// Copyright hadd contributors 2026` (previously `Boundary Unlimited contributors`), as is the copyright line of `LICENSES/MIT.txt`, and the changelog section is `## Unreleased (hadd)`. Links to this repository's issues and pull requests in the changelog use the `paktek123/hadd` address.
* worker: add `NewSessionLookupFunc`, an adapter from the controller session client to the recording bucket lookup. It always names the requesting worker and replaces any controller error with a fixed one. Nothing calls it yet, so no behaviour changes. Refs #455.
* notifier: add config tests that a non-list, non-string-element or mixed `events` value in the `notifier` stanza is rejected (Refs #475).
* fix: the worker ssh rule set wiring (`internal/daemon/worker/proxy/ssh/session_rulesets.go`) and the kubernetes session input (`internal/daemon/controller/handlers/targets/kubernetes/session_input.go`) imported `github.com/hashicorp/boundary/internal/...` after the module rename, so those packages did not build. They now import `github.com/paktek123/hadd/internal/...` (Refs #497, #397).
* cli: `boundary connect kube` refuses a session for a `kubernetes` target that carries no usable brokered json credential instead of falling back to bare `--server` flags (Refs #398)
* kubernetes targets: test that `CreateTarget` stores validated `ca_certificate` and `tls_server_name` and refuses unvalidated trust material on write (test only, no behaviour change). Refs #405.
* docs: a documentation site built with MkDocs Material from the pages under `docs/` (`mkdocs.yml`, `docs-site/`). The design documents under `docs/rfc` are not published: the build removes the links to them and fails if one is left. The GitHub Pages workflow is not part of this change because the push token cannot change workflow files; it is in the pull request description. The README links to the site.
* docs: the release process has two trackers, `Release tracker: major` (3 major changes make a major release, `0.22.0` to `0.23.0`) and `Release tracker: minor` (5 minor changes or bug fixes make a minor release, `0.22.0` to `0.22.1`). If both thresholds are met the major release is made. The release manager routine follows this.
* notifier: `type = "email"` is accepted in the controller `notifier` stanza (`host`, `port`, mandatory `tls_mode`, `from`, `to`, optional `username`, `password` (requires `username`) as an `env://` or `file://` reference, `controller_address`, `events`). Messages use fixed templates over the TLS-only guarded SMTP client with a per-destination rate limit; an email destination that cannot be built stops the access-request API from registering (fail closed). Also fixes the stale module import in `internal/notify/sender/smtp_client.go` (Refs #496). All email destinations of a controller share one cap of 60 messages per minute (burst 20) on top of the per-destination limit. A destination that cannot be built still leaves the access-request API unregistered rather than stopping the controller (security decision on #496).
* docs: the delivery-status tables in `docs/data-masking.md` and `docs/guardrails.md` now say that the ssh handler applies delivered rule sets through `applySessionRuleSets` while nothing delivers or passes a set yet (documentation only). Refs #497.
* worker: the proxy handler now receives the `session_rule_sets` delivered in LookupSession (`Session.GetSessionRuleSets` returns a snapshot copy, passed with `proxy.WithSessionRuleSets`), so the ssh handler can apply them. The controller does not deliver any yet, so no behaviour changes. Refs #497.
* worker: add `NewControllerBucketSource`, which composes the session lookup client, the LookupSession bucket lookup and an opener into a `RecordingBucketSource` (secret held in the redacting ref and zeroed after open, fail closed). Nothing installs it yet, so no behaviour changes. Refs #455.
* controller: add `recordingBucketForWorker`, a fake-driven assembler that consults `RecordingBucketCredentialAllowed` first and reads the bucket secret from a source only when allowed, failing closed with fixed error text. Nothing calls it yet, so no behaviour changes. Refs #527, #365.
* controller: add `policyFieldErrors` to the ssh target handler, a pure validation of the host key policy attributes with `hostkeypolicy.RequireForFeatures` (a policy is required with injection or recording, optional but valid otherwise; fixed messages, no key text). Nothing calls it: the API still refuses `host_key_policy_keys` and `host_key_policy_cas` with "not yet supported" because the controller does not yet deliver the stored policy to the worker (Refs #445).
* controller: `LookupSession` now fills `session_rule_sets` through `sessionRuleSetsForWorker` (`internal/daemon/cluster/handlers/session_rule_sets.go`), failing closed when a kind is required with no source or the source fails. No rule set holder is installed and no target option requires masking or guardrails yet, so nothing is required and the response is unchanged today (Refs #443).
* controller: add a descriptor test (`recording_bucket_canary_test.go`) that fails if the secret `RecordingBucket` or a `recording_bucket` field becomes reachable from the client-facing `AuthorizeSessionResponse`, `SessionAuthorization` or `SessionAuthorizationData` (Refs #528). Test only; `LookupSession` still does not fill the bucket.

* docs: `docs/ssh-host-key-policy.md` lists the merged but unwired host key policy pieces (refused API attributes, `RequireForFeatures`, `EmitChange`, `SshPolicyFromTarget`, `NewSshProtocolContext`) so the status page matches main (Refs #364).
* docs: `docs/kubernetes-target.md` now lists `BuildSessionInput` (merged, not yet called from session authorization) and drops the stale and duplicated "not yet available" text (Refs #339).
* controller: tcp, rdp and ssh sessions that need nothing enforced now carry an explicit `PlainRelaySessionInput`, and the worker's handler selection runs them with the tcp handler. A missing input is still accepted; refusing it follows in #691 (Refs #690).

## 0.22.0 (2026/12/10)

### Major changes

* controller config: Add the `policy_engine { authorizer_id, url, secret, timeout, cache_ttl }` stanza. When present the controller builds the fail-closed external authorizer (`policyhook.Build`, https only, `env://`/`file://` secret reference, guarded dialer, per-decision audit event) and installs it with `Service.WithSessionAuthorizer`, so `AuthorizeSession` consults it after the grants; an invalid block or unresolvable secret stops startup (see `docs/policy-engine.md`, [#64](https://github.com/paktek123/hadd/issues/64)). ([PR #266](https://github.com/paktek123/hadd/pull/266))
* event sinks: `http` and `syslog` sinks are now delivered. `event.RegisterNetworkSinkFactory` (registered by `internal/event/netsink` and linked in `cmd/boundary`) builds a bounded, best-effort, non-blocking writer for each network sink and `NewEventer` attaches it as the sink node; without a registered factory (or if building it fails) the configuration is still refused with `ErrNetworkSinkNotSupported`/an error (fail closed). Known limit: there is no shutdown hook yet, so entries still queued when the process exits may be dropped. Refs #55, #56, #54. ([PR #308](https://github.com/paktek123/hadd/pull/308))
* event sinks: `http` and `syslog` sinks are now delivered. `event.RegisterNetworkSinkFactory` (registered by `internal/event/netsink` and linked in `cmd/boundary`) builds a bounded, best-effort, non-blocking writer for each network sink and `NewEventer` attaches it as the sink node; without a registered factory (or if building it fails) the configuration is still refused with `ErrNetworkSinkNotSupported`/an error (fail closed). Entries still queued when the process is killed (rather than shut down normally) may be dropped; normal shutdown drains the queues through `Eventer.FlushNodes`. Refs #55, #56, #54. ([PR #308](https://github.com/paktek123/hadd/pull/308))
* access requests API: the controller registers `AccessRequestService` only when the `access_requests` stanza is enabled and valid (`internal/daemon/controller/accessrequest_server.go`); otherwise it stays unregistered (fail closed). Every RPC still needs an explicit `access_requests:*` grant. No notifier is wired in this slice (see #346), so no notification is sent. Refs #322. ([PR #436](https://github.com/paktek123/hadd/pull/436))

### Minor changes and bug fixes

* event sinks: `Eventer.FlushNodes` (called at controller and worker shutdown) now also closes network sink writers, draining their bounded queue (the context bounds the drain; leftovers are counted as dropped), so queued `http`/`syslog` entries are not silently lost at exit. Refs #55, #56. ([PR #311](https://github.com/paktek123/hadd/pull/311))
* api: Generate the Go SDK options for `KubernetesTargetAttributes` (`api/targets/kubernetes_target_attributes.gen.go`, `WithKubernetesTarget*` options). The API still rejects `kubernetes` targets (Refs #25). ([PR #393](https://github.com/paktek123/hadd/pull/393))
* cli: Add `boundary targets create kubernetes` and `targets update kubernetes` (generated `kubernetes_targets.gen.go` plus `kubernetes_funcs.go`, adapted from the rdp commands without session-recording flags). The controller still rejects `kubernetes` targets, so these commands fail closed until the handler lands (Refs #25). ([PR #393](https://github.com/paktek123/hadd/pull/393))
* cli: Add `boundary access-requests create|read|list|approve|deny|cancel|revoke` over the new `api/accessrequests` SDK. The controller does not serve the access-request API yet (#322), so the commands fail closed; authorization (explicit grants, no self-approval) is enforced server side (Refs #323). The commands take an optional `-version` and are covered by httptest tests. ([PR #392](https://github.com/paktek123/hadd/pull/392))
* runbooks: Register the `RunbookService` gRPC server and HTTP gateway in the controller (`internal/daemon/controller/runbook_wiring.go`), serving only `GetRunbook`, `ListRunbooks` and `DeleteRunbook` over the DB repository. Every RPC is authorised by `VerifiedCallerResolver` (`auth.Verify`) and the explicit `runbooks:*` grants; create and update stay `Unimplemented`, and the API stays unregistered when the repository, emitter or resolver cannot be built. Failures are returned as API errors, so the HTTP gateway answers 401 and 403 instead of 500 (Refs #320). ([PR #353](https://github.com/paktek123/hadd/pull/353))
* runbooks: The controller now serves the pin-only `CreateRunbook` and `UpdateRunbook` RPCs (`internal/daemon/controller/runbook_wiring.go`). Each call is gated by the explicit `runbook` create or update grant (no wildcard coverage), and created or changed definitions are `unverified`, so run and approval refuse them. Run stays unimplemented. Refs #279. ([PR #394](https://github.com/paktek123/hadd/pull/394))
* targets: The boundary binary now links the `kubernetes` target subtype and its controller handler (`cmd/boundary/package_registry_oss.go`), so `kubernetes` targets can be created and updated through the API. Worker relay refuses every kubernetes session until #26 lands, so sessions stay fail closed. The guard test in `cmd/boundary/kube_unregistered_test.go` now allows only these two imports. Refs #336. ([PR #395](https://github.com/paktek123/hadd/pull/395))
* targets cli: `boundary targets create|update kubernetes` now rejects a non-positive or out-of-range `-session-max-seconds` duration instead of wrapping it, and the flag handling has table-driven tests (follow-up to review of #329).
* targets: `ListTargets` now includes `kubernetes` targets. The list templates in `internal/target/query.go` had no `kubernetes_targets` branch, so kubernetes targets were silently dropped from every list page (Refs #336).
* runbooks CLI: Add `boundary runbooks read` and `boundary runbooks delete` (`internal/cmd/commands/runbookscmd`), mirroring the generated CLI layout, with the `runbooks` entry in `internal/cmd/gencli/input.go`. Output shows the pinned reference and metadata only; the script body is never printed. `create`, `update` and `list` are not included because the SDK does not generate them yet (Refs #427). ([PR #429](https://github.com/paktek123/hadd/pull/429))
* config: `access_requests.max_ttl` now has a hard ceiling of 7 days (`168h`). A larger value fails at startup with a configuration error; it is never clamped. Refs #426 (ceiling for #322). ([PR #428](https://github.com/paktek123/hadd/pull/428))
* config: a `masking_rules` or `guardrail_rules` block now fails the load with "not yet supported". Before, an unknown block was ignored, so a controller could look configured while nothing masked or guarded (Refs #411). ([PR #439](https://github.com/paktek123/hadd/pull/439))
* api: the runbooks client gains hand-written `Create`, `Update` and `List` (`api/runbooks/runbooks_ext.go`). Create and Update refuse an unpinned reference client-side and send only pin fields; `List` returns one page. The CLI does not use them yet. Refs #433. ([PR #435](https://github.com/paktek123/hadd/pull/435))
* runbooks CLI: add `boundary runbooks list` (`internal/cmd/commands/runbookscmd`), generated from the `runbooks` entry in `internal/cmd/gencli/input.go`. It shows the pinned reference and metadata only, never a script body. `create` and `update` are not added yet because they need parameter and selector flags that the generator does not produce (Refs #434). The SDK's `RunbookListResult` gains `GetItems` and `GetResponse` so the generated command can read a page. `list` takes `-scope-id` (default `global`). The gencli `Scope` container now has a `SkipRecursive` option, so the runbooks list command does not expose a `-recursive` flag that the runbooks API does not support. ([PR #450](https://github.com/paktek123/hadd/pull/450))
* runbooks CLI: add `boundary runbooks create` and `boundary runbooks update`, hand-written in `internal/cmd/commands/runbookscmd/pin.go`. They take the pinned reference only (`-name`, `-description`, `-scope-id`, `-interpreter`, `-commit-sha`, `-script-path`; update also takes `-id` and `-version`). They accept no parameters, no selector and no script body, and the SDK refuses an unpinned commit before sending (Refs #453). ([PR #459](https://github.com/paktek123/hadd/pull/459))
* docs: `docs/runbooks.md` now documents `boundary runbooks create|read|list|update|delete` and their flags, states that only a pinned reference is accepted (no script body, parameters or selector), that CLI-created definitions are `unverified`, and that running a runbook is not supported. The stale "no CLI for create and update" statements are removed. Docs only (Refs #463). ([PR #464](https://github.com/paktek123/hadd/pull/464))
* access requests: the `notifier` stanza is now accepted. At controller startup the validated destinations are built into one notifier fan-out and handed to the access-request service, which notifies on committed transitions. Delivery is best-effort: a failed notification never changes request state. If the fan-out cannot be built, the access-request API is not registered (fail closed) and a fixed-reason system event is written (Refs #346). ([PR #457](https://github.com/paktek123/hadd/pull/457))
* access requests: security fix. Create, get, list and cancel previously needed only an authenticated caller; every RPC now requires the explicit `access_requests` grant for its action (create, read, list, cancel, approve, deny) in the request's scope, and wildcard grants never count. A caller without the grant gets `PermissionDenied` and nothing changes (Refs #322). ([PR #472](https://github.com/paktek123/hadd/pull/472))

### Internal

* Added `ssh` and `rdp` target types to the community edition. Both support
  host sources, aliases, and brokered credentials. Default ports are 22 for
  `ssh` and 3389 for `rdp` when not specified.
  * Credential injection is not supported; only the brokered credential
    purpose is accepted.
  * Session recording is not supported; setting `enable_session_recording` or
    `storage_bucket_id` on these targets returns an error.
* Added a design RFC for SSH session recording (`docs/rfc/ssh-session-recording.md`).
* Added a design RFC for SSH credential injection (`docs/rfc/ssh-credential-injection.md`).
* Added an internal, not-yet-wired fail-closed SSH host key policy package
  (`internal/daemon/worker/proxy/ssh/hostkey`): pinned keys and/or host CAs,
  no trust-on-first-use. Nothing is enabled by this change.
* Added a design RFC for a `kubernetes` target type (`docs/rfc/kubernetes-target.md`).
* Added a design RFC for data masking of proxied sessions (`docs/rfc/data-masking.md`, [#148](https://github.com/paktek123/hadd/issues/148)). Docs only.
* Added the `injectauth` library (`internal/daemon/worker/proxy/ssh/injectauth`) that converts injected ssh credentials (password, private key with optional passphrase) into `x/crypto/ssh` auth methods with fail-closed parsing. Library only; not wired into the worker yet.
* Added `internal/bsr/playback`, a validate-then-convert export pipeline for
  session recordings that writes nothing unless validation passes (library
  only, not wired to the CLI yet, not user-visible).
* Added `internal/daemon/worker/proxy/ssh/recguard`, a fail-closed guard for SSH
  session recording that terminates the session and marks the recording
  incomplete on any write or quota failure (library only, not wired to the
  worker yet, not user-visible).
* Added a standalone, not-yet-wired brokered credential shape validator for
  `boundary connect kube` (`internal/cmd/commands/connect/kubecreds`). No
  behaviour change.
* Added a standalone, not-yet-wired upload retry/backoff manager for SSH
  session recordings (`internal/daemon/worker/recording/upload`). No behaviour
  change.
* Added a standalone, not-yet-wired bounded scratch store for SSH session
  recordings with a fail-closed quota and orphan recovery
  (`internal/daemon/worker/recording/scratch`). No behaviour change.
* Added the `recording/bsrfs` library, a BSR `storage.FS` backed by the bounded
  scratch store (new `scratch.Store.WriteFile`/`FilePath`), so BSR bytes count
  against the quota and fail closed. Library only; not wired into the worker.
  ([Issue #132](https://github.com/paktek123/hadd/issues/132))
* Added an AST-based guard test that forbids `InsecureIgnoreHostKey` and nil or
  missing `HostKeyCallback` in the worker SSH proxy packages.
* Added pure-Go helpers for the SSH client-facing host key: a per-session
  ephemeral Ed25519 key generator with a redacting private key type
  (`internal/daemon/worker/proxy/ssh/hostkey`) and a CLI temporary `known_hosts`
  writer (`internal/cmd/commands/connect`). Neither is wired to sessions yet.
* Added `internal/target/ssh/hostkeypolicy`, a pure-Go validator for SSH host key
  pinning (`host_keys`) and host CA values. It is not yet wired to the API.
* Added an internal worker library (`internal/daemon/worker/proxy/kube`) that relays
  a connection to a Kubernetes API server over mandatory verified TLS. It is not
  registered in the worker and enables no user-visible feature yet.
* Added internal, not yet wired, kubeconfig builder helpers for the planned
  `boundary connect kube` command (builds a TLS-verifying kubeconfig, writes it
  to a private 0600 temp file, and rejects exec-plugin kubeconfigs). No new
  target type or flag is enabled by this change.
* Added hadd logo and updated `README.md` to describe the
  community-maintained fork and how to contribute.
* Added an internal, not-yet-wired SSH channel recorder library that writes
  channel data and requests into BSR containers (`internal/bsr/ssh/recorder`).
  `enable_session_recording` is still rejected on `ssh` targets.
* Added an internal, not-yet-wired, fail-closed client-facing SSH server for the
  worker SSH proxy (`internal/daemon/worker/proxy/ssh`). Nothing is enabled by
  this change.
* Added an internal, not-yet-wired upstream SSH client for the worker SSH proxy
  (`internal/daemon/worker/proxy/ssh`): dials the target with injected
  credentials and a mandatory host key callback. Nothing is enabled by this
  change.
* Hardened the internal, not-yet-wired worker SSH proxy server
  (`internal/daemon/worker/proxy/ssh`): deny-by-default channel type, channel
  request and global request allowlists, and a per-connection channel cap.
  Nothing is enabled by this change.
* Added an internal, not-yet-wired function in `internal/cmd/commands/connect`
  that turns a brokered Kubernetes credential into a private local kubeconfig
  (library only; composes `kubecreds.Parse` and the kubeconfig builder). No
  `connect kube` flag or target type is enabled by this change.
* Added `RecordingUpstream` (`internal/daemon/worker/proxy/ssh/recording.go`), an `Upstream` wrapper that records every channel's data and requests through the BSR recorder before delivery, reserves scratch capacity before dialling and fails closed through `recguard`. Library only; not wired into the worker. ([Issue #119](https://github.com/paktek123/hadd/issues/119))
* Added SSH certificate support to the `injectauth` library: `Input.Certificate` (authorized-key format user certificate) is wrapped with the private key via `ssh.NewCertSigner`; non-user, expired, not-yet-valid, unparsable and key-mismatched certificates are rejected with `ErrBadCertificate`. Library only; not wired into the worker yet. ([Issue #120](https://github.com/paktek123/hadd/issues/120))
* Added an internal, not-yet-wired `ssh.HandleSession` in
  `internal/daemon/worker/proxy/ssh` that composes the client-facing server,
  an immutable host key policy snapshot, credential injection and the upstream
  client, failing closed before any upstream dial. Nothing is enabled by this
  change; the injected credential purpose stays rejected.
* Added a `Reporter` to `internal/daemon/worker/proxy/ssh` (`SessionConfig.Reporter`,
  `SessionConfig.TargetId`) that `HandleSession` calls once for an upstream host key
  verification failure (target id and SHA256 fingerprint only) and for every
  session refused before dialling (target id and a fixed reason code). A nil,
  slow or panicking reporter never stops a session from being refused.
  `NewEventReporter` writes observation events through `internal/event`. Not
  wired into the worker; nothing is enabled by this change.
* Added an internal, not-yet-wired `pinnedHostKeyArgs` in
  `internal/cmd/commands/connect` that builds the strict, pinned ssh arguments
  (`StrictHostKeyChecking=yes`, a private 0600 `UserKnownHostsFile` holding
  only the pinned ed25519 key, no `NoHostAuthenticationForLocalhost`) and
  returns an idempotent cleanup. The known_hosts writer now also rejects keys
  with options or control characters and supports non-default ports. Nothing
  supplies a pin yet; `boundary connect ssh` behaviour is unchanged.
* Added `hostkey.Validate` in `internal/daemon/worker/proxy/ssh/hostkey` with
  typed errors per failure class (empty policy, entry count and size limits,
  key options, control characters, duplicates, wildcard patterns, weak or
  unsupported algorithms, certificates). `hostkey.New` now enforces it, so an
  empty or invalid policy never yields a callback. Library only; nothing is
  enabled by this change.
* Added an optional `RecordingFactory` (`WithRecordingFactory`) to the worker
  SSH `HandleSession`. When supplied it wraps the upstream before dialling and
  a factory failure refuses the session (reason `recording_unavailable`) before
  any data is relayed. Off by default; nothing in the worker supplies a factory
  yet, so no behaviour changes.
* Added in-process end-to-end tests for the worker SSH proxy (`HandleSession`
  with the recording wrapper over the scratch store): recorded session, scratch
  quota exhaustion, disallowed channel types and upstream host key mismatch.
  Tests only.
* worker: Add the standalone `recording/finalize` library (finish, upload, then
  discard scratch data only after a verified upload). Library only: it is not
  wired into the worker and enables nothing.
  ([Issue](https://github.com/paktek123/hadd/issues/130))
* worker: Add `finalize.Recover`, a startup orphan-recovery driver that pushes
  recordings left by a crashed worker through finalisation (incomplete ones are
  kept, never deleted). Library only; not wired into the worker.
  ([Issue](https://github.com/paktek123/hadd/issues/131))
* Added `NewRecordingFactory` to the worker SSH proxy: the concrete
  `RecordingFactory` composing the BSR recorder, the scratch store `storage.FS`
  adapter and finalisation on close. Quota or recorder errors refuse the
  session; a failed finalisation keeps the scratch data and is reported. Not
  wired into the worker; nothing is enabled by this change.
  ([Issue](https://github.com/paktek123/hadd/issues/141))
* Added `WithRecordingRequired` to the worker SSH `HandleSession`: when set,
  the session is refused (reason `recording_unavailable`) before the upstream
  is dialled unless a working recording factory is configured, including when
  the factory is nil or returns a (typed) nil upstream. Off by default; nothing
  in the worker uses it yet.
  ([Issue](https://github.com/paktek123/hadd/issues/140))
* Added the standalone `internal/masking` package: a pure-Go streaming redactor
  with built-in detectors (Luhn-validated card numbers, email, AWS access key
  id, JWT, PEM private key) and custom RE2 detectors. Redacts across write
  boundaries and fails closed. Library only; not wired and nothing accepts
  masking rules yet.
  ([Issue](https://github.com/paktek123/hadd/issues/147))
* Added the standalone `internal/accessrequest` package: a pure-Go just-in-time
  access request lifecycle state machine (create, approve, deny, cancel, revoke,
  expire) with an injected clock and fail-closed validation. Library only; not
  wired into the controller and nothing is enabled by this change.
  ([Issue](https://github.com/paktek123/hadd/issues/144))
* Added the `accessrequest.Repository` interface, a concurrency-safe in-memory
  implementation and `Sweeper` that expires due pending and approved requests
  (version conflicts retried once, then skipped). Library only; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/145))
* Added a design RFC for guardrails on proxied sessions (`docs/rfc/guardrails.md`, [#156](https://github.com/paktek123/hadd/issues/156)). Docs only.
* Added `accessrequest.EffectiveGrants`, a pure time-bounded grant overlay
  evaluator: only approved, decided and unexpired requests contribute grants
  (expiry instant counts as expired); unparsable grants and malformed requests
  contribute nothing and are reported. Library only; not wired into
  authorization.
  ([Issue](https://github.com/paktek123/hadd/issues/146))
* Added masking rule model and `masking.Compile`: selects enabled rules for a
  session (empty selectors match nothing; `AllTargets` must be explicit),
  enforces regex/rule-count/replacement limits and fails closed. Library only;
  not wired and nothing accepts rules yet.
  ([Issue](https://github.com/paktek123/hadd/issues/155))
* Added audit event types for the access request lifecycle (create, approve,
  deny, cancel, expire, overlay-authorized) to `internal/accessrequest`, with
  an `Emitter` interface, a recording fake, and constructors that reject
  credential-looking input. Library only; nothing emits them yet.
  ([Issue](https://github.com/paktek123/hadd/issues/154))
* Added approval policy checks to `internal/accessrequest`: `ValidateApproval`,
  `RecordApproval`, `GrantHash` and `VerifyApprovedGrants` (no self-approval,
  approver must hold the approve action and every requested grant, wildcard
  grants need an exact match, bounded TTL, grant-hash binding). Library only;
  not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/153))
* Added counts-only masking audit events to `internal/masking` (`Event`,
  `Emitter`, `Aggregator`): one event per rule and time window carrying only
  session id, rule id, detector, count, window and principal id, with canary
  leak tests. Library only; nothing emits them yet.
  ([Issue](https://github.com/paktek123/hadd/issues/165))
* Hardened the `internal/masking` redactor buffer: bounded held buffer with a
  compile-time maximum pattern length, backing array zeroed on Close, error and
  panic, and panics recovered without leaking buffer content. Library only;
  not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/163))
* Added database migration 113 creating the inert `target_kubernetes` subtype
  table (with history and deleted tables, triggers, and the updated
  `target_all_subtypes` and warehouse views) and its SQL tests. No protos, API,
  CLI or domain code: the target type cannot be created by users yet.
  ([Issue](https://github.com/paktek123/hadd/issues/166))
* Added `WithMasking` and `WithMaskingRequired` handle options to the SSH
  session handler. When set, all target-to-client channel and extended data
  is redacted by a per-channel `internal/masking` redactor below the recording
  wrapper (recordings hold masked bytes only); a redactor error or panic ends
  the channel and the session with no unscanned bytes delivered. Not wired:
  nothing calls the options yet.
  ([Issue](https://github.com/paktek123/hadd/issues/173))
* Added `internal/notify`, a pure-Go library with a signed webhook notifier
  (HMAC-SHA256 over timestamp and body, HTTPS only, SSRF-safe dialer that
  re-checks the dialed address, no redirects or proxies, size caps, bounded
  retries, no secrets or URLs in errors). Library only; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/175))
* Added database migration 114 creating the inert `access_request` and
  `access_request_approval` tables (with state and decision enum tables,
  immutability, forward-only state and self-approval triggers) and their SQL
  tests. No protos, API, CLI or domain code, and no new grant actions: nothing
  reads or writes these tables yet.
  ([Issue](https://github.com/paktek123/hadd/issues/174))
* Recorded the security reviewer's binding decisions in the data masking RFC
  (`docs/rfc/data-masking.md`), replacing its open security questions. Docs
  only.
  ([Issue](https://github.com/paktek123/hadd/issues/162))
* Added `masking.EffectivePolicy`: computes the effective masking rules for a
  session (mandatory built-in detectors on recording-enabled targets, parent
  scope rules that child scopes cannot disable or override, stable rule-set
  hash, fails closed, no implicit pass-through). Library only; not wired and
  nothing accepts rules yet.
  ([Issue](https://github.com/paktek123/hadd/issues/164))
* Added `internal/guardrails`: guardrail rule model and compiler (prefix and
  RE2 matchers, deny/require_review actions, explicit selectors where empty
  means none, length and rule-count limits with hard maxima, stable rule-set
  hash, fails closed). Library only; not wired and nothing accepts rules yet.
  ([Issue](https://github.com/paktek123/hadd/issues/172))
* Recorded the security reviewer's binding decisions in the guardrails RFC
  (`docs/rfc/guardrails.md`), replacing its open security questions. Docs only.
  ([Issue](https://github.com/paktek123/hadd/issues/180))
* Added the guardrails command normaliser, evaluator and block counter
  (`internal/guardrails`: raw-or-NFKC-normalised matching, 8 KiB cap, fail closed,
  optional default-deny allow list, per-session block counter). Library only;
  not wired and nothing accepts rules yet.
  ([Issue](https://github.com/paktek123/hadd/issues/181))
* Added counts-only guardrails audit event types, constructors and an `Emitter`
  interface with a recording fake (`internal/guardrails`). Events hold no command
  text, fragments, offsets or command hash; canary and reflection tests enforce
  it. Library only; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/182))
* Added `notify.FromAccessRequest` (fixed-template, no free text), a fail-isolated
  concurrent `notify.FanOut` with per-notifier timeouts and secret-free aggregated
  errors, and a `RecorderNotifier` fake (`internal/notify`). Library only; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/183))
* Added the access requests RFC (`docs/rfc/access-requests.md`) recording the
  security reviewer's decision (overlay at authorization time, approver model 3).
  Docs only.
  ([Issue](https://github.com/paktek123/hadd/issues/15))
* Added `accessrequest.Service` composing the state machine, approval policy,
  audit events and notifier behind `Create`, `Approve`, `Deny` and `Cancel`
  (audit emitted before commit and fail closed; notifier never sees the
  justification and cannot fail the operation). Library only; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/191))
* Added the optional `WithGuardrails` option for the SSH session handler
  (`internal/daemon/worker/proxy/ssh`): exec requests are evaluated before they
  are forwarded, block/review forward nothing, shell and subsystem requests are
  refused unless `WithGuardrailAllowInteractive`, and the session ends after the
  Nth block. Off by default; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/184))
* Added `MergeOverlay` and `GrantOverlaySource` (`internal/accessrequest`), a fail-closed
  merge of approved, unexpired access-request grants after base grant resolution.
  Library only; not wired.
  ([Issue](https://github.com/paktek123/hadd/issues/190))
* Added a design RFC for runbooks (`docs/rfc/runbooks.md`) recording the security
  reviewer's binding-only parameter decision. Docs only; nothing is enabled.
  ([Issue](https://github.com/paktek123/hadd/issues/192))
* runbook: Add `internal/runbook/source`, a pure-Go pinned-commit Git source library (full 40-hex SHA only, path checks, size/file-count limits, script-hash pin with pre-execution verification, fake fetcher and conformance helper). No git or network code; not wired. Refs #201.
* runbook: Add `internal/runbook`, a pure-Go runbook definition model and parameter validator (types, RE2 regex, enum/int/bool, length caps, reserved variable names, fail closed, values never in errors). Not wired: nothing accepts runbooks yet. Refs #197.
* runbook: Add `runbook.Render`, a binding-only renderer: the pinned script is passed byte for byte and parameter values travel only as `RB_`-namespaced environment variables (no text substitution); `Invocation` never prints values. Not wired. Refs #198.
* runbook: Add `runbook.Lint`, a static tripwire for unsafe re-evaluation in script bodies (eval, `sh -c` with a parameter, sourcing a parameter, command substitution around a parameter, unquoted expansion), and make `Compile` reject findings unless the caller passes `WithLintPassMarker`. Lint is a tripwire, not a guarantee. Not wired. Refs #199.
* runbook: Add names-only audit events (`runbook.run_requested/started/finished/rejected`) to `internal/runbook` with canary leak tests; events carry parameter names, never values or value hashes. Not wired. Refs #200.
* notify: Add an integration test (tests only) proving `accessrequest.Service` -> `FromAccessRequest` -> `FanOut` -> `WebhookNotifier` compose: one signed delivery per step, no justification or grants leaked, failing/hanging endpoints do not break the Service, private destinations refused. ([Issue](https://github.com/paktek123/hadd/issues/220))
* accessrequest: `Sweeper` now emits an `access-request.expire` audit event before expiring a request and skips the request (state unchanged) if the emit fails or panics; new `NewSweeper` requires an emitter unless `WithoutAudit()` is given. Library only; not wired. ([Issue](https://github.com/paktek123/hadd/issues/219))
* notify: Add `WebhookConfig.Format`, an optional body formatter for `WebhookNotifier` (validated first, size-capped, signed, formatter error/panic fails with a fixed error); default JSON unchanged. Library only; not wired. ([Issue](https://github.com/paktek123/hadd/issues/218))
* masking: Add `masking.WithOnRedact` (counts-only per-detector redaction callback, exact across chunk splits, panic fails closed) and `Aggregator.RedactorCallback`. Library only; not wired. ([Issue](https://github.com/paktek123/hadd/issues/217))
* event: Add `internal/event/sinkqueue`, a pure-Go bounded batching queue with retry/backoff for event sinks that honours the delivery guarantee (Enforced fails closed, BestEffort drops oldest and counts drops). Library only, no network, not wired. ([Issue #207](https://github.com/paktek123/hadd/issues/207))
* event: Add `internal/event/syslogfmt`, a pure-Go RFC 5424 syslog message formatter (header validation, SD-PARAM escaping, control-character escaping so one event cannot forge a second line, size caps, RFC 6587 octet counting). Library only, no sockets, not wired. ([Issue #208](https://github.com/paktek123/hadd/issues/208))
* runbook: Add `internal/runbook/approval`, a pure-Go approval binding (runbook ref, pinned commit SHA, script hash and parameter-name set) whose `Verify` fails closed on any mismatch; parameter values never appear in it. Library only, not wired. ([Issue #211](https://github.com/paktek123/hadd/issues/211))
* notify: Add `internal/notify/teams`, a pure, not-yet-wired Microsoft Teams Adaptive Card formatter for `notify.Event` (markdown/mention-escaped, no actions or URLs). No behaviour change ([#210](https://github.com/paktek123/hadd/issues/210)).
* notify: Add `internal/notify/slack`, a pure, not-yet-wired Slack Block Kit formatter for `notify.Event` (mrkdwn-escaped, mention-neutralised, rejects over-long content, no buttons or URLs). No behaviour change ([#209](https://github.com/paktek123/hadd/issues/209)).
* licensing: Go files written from scratch for this fork (access requests, runbooks, masking, guardrails, notifications, event sink libraries, recording finalisation) now carry a `Copyright hadd contributors` / `SPDX-License-Identifier: MIT` header instead of the upstream IBM/BUSL one. Upstream and adapted files are unchanged. See `NOTICE.md`.
* licensing: the same MIT header now also covers the worker SSH proxy and Kubernetes proxy, BSR playback and SSH recorder, and the new `boundary connect` Kubernetes and SSH pinning files; `NOTICE.md` now lists the MIT-licensed files and points to the original BUSL text for upstream files.
* notify: Add `slack.NewSender`, a Slack webhook `notify.Notifier` that reuses the `notify.WebhookNotifier` transport (https only, SSRF-safe dialer, no redirects, caps) with the `slack.Format` body; the webhook URL never appears in errors. Not wired to any runtime path.
* notify: Add `teams.NewSender`, a Teams webhook `notify.Notifier` that reuses the `notify.WebhookNotifier` transport (https only, SSRF-safe dialer, no redirects, caps) with the `teams.Format` body; the webhook URL never appears in errors. Not wired to any runtime path.
* Moved the SSRF-safe dialer out of `internal/notify` into the shared package `internal/netguard` ([#54](https://github.com/paktek123/hadd/issues/54)) so the webhook senders and future audit sinks use one audited implementation. No behaviour change; `notify.ErrBlockedDestination` and `notify.Resolver` are kept as aliases.
* Added `internal/policyhook` ([#62](https://github.com/paktek123/hadd/issues/62)), a not-wired client library for the external authorizer RFC: additive-only (AND with grants), fail closed on every error, bounded response, DENY-only opt-in cache, every decision audited and an unauditable allow denied. Nothing selects or calls it yet.
* Added a design RFC for an external authorizer hook on session authorization (`docs/rfc/external-authorizer.md`, [#63](https://github.com/paktek123/hadd/issues/63)): additive-only, always fail closed, DENY-only short cache. Docs only.
* kubernetes target: Add the generated `controller.storage.target.kubernetes.store.v1.Target` store proto (`internal/target/kubernetes/store`, [#24](https://github.com/paktek123/hadd/issues/24)) matching the `target_kubernetes` table of migration 113. Nothing registers or uses it yet; no `kubernetes` target type is enabled.
* ssh proxy: Add the `WithMaskingAudit` handler option ([#173](https://github.com/paktek123/hadd/issues/173)): when masking is enabled, counts-only `masking.redactions` audit events (session, rule set, detector label, count, window; never matched values) are emitted through the supplied emitter, and an emitter failure terminates the channel and session. `MaskingPolicy.NewRedactor` and `masking.Policy.NewRedactor` now accept `masking.Option`s (policy settings always win). Not wired to any production caller.
* runbook: Add `internal/runbook/run` ([#230](https://github.com/paktek123/hadd/issues/230)), a fail-closed run orchestrator (fetch pinned script, re-verify hash, validate params, check target selector and approval binding, render, emit start audit event, then call an `Executor`). Fakes only; not wired to any runtime path.
* kubernetes target: Add the `internal/target/kubernetes` domain subtype ([#24](https://github.com/paktek123/hadd/issues/24)) mirroring `internal/target/rdp`, and the `tkube` public id prefix in `globals`. Brokered credential purpose only; session recording is a no-op. The package is not blank-imported by any binary, so no `kubernetes` target type is enabled and nothing in the API/CLI accepts it.
* notify: Add `sender.NewSenderFromConfig` (`internal/notify/sender`, [#231](https://github.com/paktek123/hadd/issues/231)), a fail-closed factory that selects the webhook, Slack or Teams notifier from a plain `SenderConfig` struct; unknown types, empty and non-https URLs are rejected, every sender uses the guarded dialer, and the config never prints its URL or secret. Not wired to any runtime path or configuration key.
* ssh proxy: Register the `ssh` worker proxy handler ([#242](https://github.com/paktek123/hadd/issues/242)). It refuses every session, before any byte is relayed, unless a session input decoder supplies an upstream host key policy; no decoder exists yet and the worker does not select the handler, so no ssh session can be served and nothing new is enabled.
* targets: `AuthorizeSession` can now consult an external authorizer (`Service.WithSessionAuthorizer`, satisfied by `policyhook.Hook`) after the built-in grants allowed the request; the result is the AND of both and any deny, error, timeout or invalid response returns the generic forbidden error. No controller configuration selects an authorizer yet, so nothing changes at runtime. ([#64](https://github.com/paktek123/hadd/issues/64))
* connect: `boundary connect kube` now builds a private (mode 0600) kubeconfig from a brokered `json` credential (bearer token, client certificate, or a complete kubeconfig), pointing kubectl at the local listener with `tls-server-name` set; TLS verification is never disabled, exec-plugin kubeconfigs and unsupported shapes are refused before kubectl starts, the credential is not printed, and the file is removed on exit. Without a json credential the previous flag-only behaviour is unchanged. No `kubernetes` target type is enabled yet. ([#26](https://github.com/paktek123/hadd/issues/26))
* targets: `AuthorizeSession` can now add the grants of approved, unexpired access requests to the user's role grants (`Service.WithGrantOverlay`, `targets.AccessRequestOverlay`, `auth.WithGrantOverlay`). The overlay only ever adds the exact approved grant strings, in the request scope, only for session authorization and an identified user; wildcard grants are dropped; any source, clock or audit failure, panic or missing audit sink yields no extra grants (never fail open); each overlay grant is audited (`access-request.overlay-authorized`, ids only) before use. Without a provider behaviour is unchanged, and no controller configuration or API can create access requests yet. ([#251](https://github.com/paktek123/hadd/issues/251))
* notify: Add `notify.AccessRequestNotifier`, an `accessrequest.Notifier` adapter over `notify.FanOut` (minimal payload: ids, kind, timestamp and a fixed summary), and make the access-request `Service` and `Sweeper` bound each Notify call (`NotifyTimeout`, default 15s) and record a failed, panicking or timed-out notification as an `access-request.notify-failed` audit event (identifiers only, never the error text, URL or secret). The `Sweeper` gains `WithSweeperNotifier` and a `NotifyExpired` kind. Delivery failures never change request state. No controller configuration constructs a notifier yet, so nothing changes at runtime. ([#249](https://github.com/paktek123/hadd/issues/249))
* runbook: Add the inert `runbook_definition` table (migration 115, scope-owned, pinned 40-hex commit SHA, script path, script SHA-256, JSON parameter declarations and target selector) with a sqltest, and a `runbook.Repository` (in-memory implementation) whose writes re-validate every definition: floating refs, short SHAs, reserved or duplicate parameter names and unsafe paths are rejected (`runbook.NewStoredDefinition` compiles with the same validator the executor uses). No proto, API, CLI or `runbooks:*` grant exists, so nothing accepts runbooks yet. ([#246](https://github.com/paktek123/hadd/issues/246))
* ssh proxy: The registered `ssh` handler now fails closed for sessions whose decoded input enables recording (`SessionConfig.RecordingEnabled`): it refuses them, before dialling upstream, unless a `RecordingFactory` was installed with `InstallRecordingFactory`, and otherwise passes `WithRecordingFactory` + `WithRecordingRequired`. Adds `RecoverScratch` for startup orphan recovery ([#243](https://github.com/paktek123/hadd/issues/243)). Still no decoder, no worker startup wiring and no API/CLI option, so recording is not yet enabled for any session.
* event: Add `internal/event/syslogsink`, the UDP/TCP/TLS transport for RFC 5424 syslog sinks (implements `sinkqueue.Sender`; octet-counted framing via `syslogfmt`; TLS 1.2 minimum, certificate verification always on with no skip option; errors never echo entries or addresses). Not wired: there is no sink type or HCL option, so nothing can enable it yet ([#56](https://github.com/paktek123/hadd/issues/56)).
* event: Add `internal/event/httpsink`, the HTTPS transport for event sinks (Splunk HEC `Authorization: Splunk` and a generic JSON-array webhook with a bearer token; implements `sinkqueue.Sender`). https only, TLS 1.2+, no redirects or proxy, guarded dialer, errors never carry the URL, token or body. Not selectable from configuration yet ([#55](https://github.com/paktek123/hadd/issues/55)).
* ssh proxy: The registered `ssh` handler now fails closed for sessions whose decoded input carries guardrails (`SessionConfig.Guardrails`): it refuses them, before dialling upstream, unless the rules compile (`guardrails.Compile`), a principal id is present and a counts-only audit emitter was installed with `InstallGuardrailsEmitter`, and otherwise passes `WithGuardrails` (interactive shells refused unless allowed by the input, session ends after N blocks) ([#245](https://github.com/paktek123/hadd/issues/245)). Still no decoder, no worker startup wiring and no rule API, so guardrails are not yet enabled for any session.
* ssh proxy: The registered `ssh` handler now fails closed for sessions whose decoded input carries masking (`SessionConfig.Masking`): it refuses them, before dialling upstream, unless a counts-only audit emitter was installed with `InstallMaskingEmitter` and the effective policy (`masking.EffectivePolicy`, built-ins mandatory on recorded sessions) compiles, and otherwise passes `WithMasking`, `WithMaskingRequired` and `WithMaskingAudit` ([#244](https://github.com/paktek123/hadd/issues/244)). Still no decoder, no worker startup wiring and no rule API, so masking is not yet enabled for any session.
* controller config: Add the `notifier "<name>" { type, url, secret }` stanza (parsed into the config parser) and `sender.BuildFanOut`; https only, no userinfo, secrets only as `env://` / `file://` references of at least 16 bytes, unknown keys rejected (see `docs/notifier.md`). The stanza is currently rejected at config load with "not yet supported" until the access-request service consumes the fan-out ([#250](https://github.com/paktek123/hadd/issues/250)).
* perms: Add the `runbook` resource type and the `execute` action. `ids=*;type=runbook;actions=...` grants parse for create, list, read, update and delete, but wildcard-type grants (`type=*`, e.g. the admin `ids=*;type=*;actions=*`) never cover runbooks, and `execute` is never authorized (a grant that names only `execute` is rejected at parse time) until the runbook executor exists. No handler, API or CLI yet ([#267](https://github.com/paktek123/hadd/issues/267)).
* worker: Worker startup now installs the counts-only masking and guardrails audit emitters on the registered `ssh` handler and, when `recording_storage_path` is set, builds the ssh recording scratch store (`<path>/ssh-scratch`) and runs `RecoverScratch` once before the worker connects to controllers (nothing is deleted). The recording factory is NOT installed yet, so sessions that require recording are still refused ([#259](https://github.com/paktek123/hadd/issues/259)). Also fixes a missing brace in `proxy/ssh/register.go` left by merging #256 and #257.
* access requests: `accessrequest.DBRepository` now implements `List` (filter by scope, requester, approver and state) and `ListActive`, which returns only approved, unexpired requests (`expires_at == now` is expired) using one injected clock (`WithClock`), never SQL `now()`. `MemRepository` gains the same `ScopeId` filter and `ListActive`. Not wired into the overlay or any API yet. Refs #270.
* runbooks: Add `internal/daemon/controller/handlers/runbooks`, the definition service (create/get/list/update/delete) over `runbook.Repository`: validation via `runbook.NewStoredDefinition` (full 40-hex commit only, lint, reserved names), explicit `type=runbook` grants (wildcards never cover runbooks), ids-only write audit events that fail closed, and run always returning "not yet supported". Not registered in the controller; no API, CLI or database repository yet. (Refs #269)
* access requests: Add `accessrequest.DBRepository`, a database-backed `Repository` over migration 114 written through the oplog (`Create` and `Get` only; `List` and `Update` return `ErrNotImplemented` until the next slices). It only creates pending requests, computes the grant hash itself and is not wired into the controller or any API (Refs #268, #261).
* access requests (db): Add migration 116, which replaces `access_request_enforce_transition` so requests can actually move into denied, cancelled, expired and revoked (migration 114 rejected the nested version bump). Terminal rows stay frozen: only a nested (trigger depth above 1) update that changes nothing but `version` (+1) and `update_time` is allowed; any other change, including a direct version-only update, still raises 23601. Covered by extended sqltests; no Go code and no API change.
* notify: `NewWebhookNotifier` now rejects wildcard `AllowedCIDRs` prefixes (`0.0.0.0/0`, `::/0`), which would have switched the netguard egress guard off. Refs #90.
* event sinks: Add outage tests for `sinkqueue` (a best-effort producer is never blocked by an unreachable endpoint, memory stays within the cap and drops are counted; an enforced producer is told the queue is full). Tests only. Refs #55.
* event sinks: `httpsink.New` now rejects wildcard `AllowedCIDRs` prefixes (`0.0.0.0/0`, `::/0`), which would have switched the egress guard off (security decision on #55). Library only. Refs #55.
* event sinks: `syslogsink` now dials only through the `netguard` egress guard (TCP, TLS and UDP): loopback, private, link-local and metadata destinations are refused unless inside the new `Config.AllowedCIDRs` allowlist, checked on the resolved address at connect time, and wildcard prefixes are invalid config. Previously it used a plain `net.Dialer`. Library only; still not selectable by configuration. Refs #56.
* event sinks: Add the `http` and `syslog` sink types to `SinkConfig` with strict validation per the security decision on #55: https only, no userinfo, `token` and TLS file options as `env://` / absolute `file://` references only (inline values refused), `allow_private_cidrs` refuses wildcard prefixes, syslog defaults to `tls` and `tcp`/`udp` need `insecure_plaintext = true`, `delivery_guarantee = enforced` is refused on network sinks, unknown HCL keys fail the load, and the config types redact when printed. No delivery is wired yet, so every valid `http` or `syslog` sink still fails at config load with "not yet supported" (enforcement-first). Refs #55, #56.
* docs: Add `docs/event-sinks.md` describing the merged, not-yet-configurable `httpsink` (Splunk HEC / JSON webhook) and `syslogsink` (RFC 5424 UDP/TCP/TLS) transports, their enforced security properties and the planned config rules. Documentation only; no behaviour change. Refs #55, #56.
* access requests: `accessrequest.DBRepository.Update` now implements the state transitions (approve, deny, cancel, revoke, expire) in one transaction through the oplog with the expected version in the where clause, so concurrent decisions yield exactly one terminal state and the others get `ErrVersionConflict`. Only forward transitions are accepted, the request fields other than state cannot change, self-approval returns `ErrSelfApproval`, and approve/deny also record the row in `access_request_approval`. Errors carry ids only. The test that disabled the transition trigger now uses real transitions. Still no API, CLI or controller wiring. Refs #271, #261.
* runbooks: Add `internal/runbook/db`, an oplog-backed `runbook.Repository` over migration 115 (create/get/list/update/delete, scope-scoped `List`, version-checked `Update` returning `ErrVersionConflict`, fixed errors that never echo database values; no script body is stored). Migration 117 registers the `runbook_definition` oplog ticket and `runbook_definition` gets a storage proto/`store` package. Not registered in the controller and no API or CLI is added. DB-backed tests need Postgres and skip otherwise. Refs #278, #89.
* docs: `docs/event-sinks.md` now states that the `http` and `syslog` sink types exist but every valid network sink is rejected as not yet supported (it said the types did not exist) (Refs #54).
* docs: Add `docs/guardrails.md`, a status page for the merged, not-yet-configurable guardrails library and `ssh` handler option (Refs #88).
* access requests: Add the `AccessRequestService` protos (create, get, list, approve, deny, cancel, revoke) and generated Go code. The service is not registered in the controller yet, so no endpoint exists and requests still cannot be created (Refs #18).
* kubernetes target: register a worker `kubernetes` proxy handler (`internal/daemon/worker/proxy/kube/register.go`) that refuses every session until a session input decoder is installed; it also refuses missing input, connection mismatch and any missing CA or server name. Nothing selects it yet and no target type is creatable, so this enables nothing (Refs #26).
* runbooks: Add the `RunbookService` protos (definition create/get/list/update/delete, no run RPC) and generated Go code. The service is not registered in the controller yet, so no endpoint exists (Refs #279).
* docs: Add `docs/data-masking.md`, which states that data masking has no API or CLI to define rules yet (only the library and the `ssh` handler option exist), lists the merged pieces and the rules the feature keeps, and warns that masking is a mitigation, not a boundary. Documentation only; no behaviour change. Refs #87.
* docs: Add `docs/runbooks.md`, an API documentation stub stating that runbooks have no API, CLI or execution yet, listing the merged libraries and schema and the grant, pinning and audit rules the feature keeps. Documentation only; no behaviour change. Refs #279.
* docs: Add `docs/access-requests.md`, which states that just-in-time access requests have no API or CLI yet, lists the merged libraries and the fail-closed, audit and grant-narrowing rules the feature keeps. Documentation only; no behaviour change. Refs #18.
* docs: Add `docs/kubernetes-target.md`, which states that the `kubernetes` target type is not registered or usable yet and lists the merged, inert building blocks and the TLS and kubeconfig properties the feature must keep. Documentation only; no behaviour change. Refs #27.
* docs: Add `docs/ssh-credential-injection.md`, which states that SSH credential injection is not available yet (`ssh` targets still accept only the `brokered` purpose), lists the merged library pieces and the properties the feature must keep. Documentation only; no behaviour change. Refs #9.
* docs: Add `docs/ssh-session-recording.md`, which states that SSH session recording is not available yet, lists the merged library building blocks, the fail-closed and key-handling properties the feature keeps, and the warning that recordings capture typed secrets. Documentation only; no behaviour change. Refs #14.
* access requests: The controller now configures the grant overlay on the target service from the database-backed access request repository (`internal/daemon/controller/accessrequest_wiring.go`), so approved, unexpired requests authorize exactly their approved grants for `authorize-session`; the overlay stays fail closed (a repository, clock or audit failure gives base grants only) and every overlay grant is audited as a controller system event. No request creation, API or CLI is added: requests still cannot be created through any endpoint. Refs #262, #3.
* access requests: `RepositorySource.OverlayRequests` now sends the scope in the repository query instead of filtering all of a user's approved requests in memory (the in-memory scope check stays as defence in depth) (Refs #262).
* recording: Add the worker recording finalizer (`internal/daemon/worker/recording_finalizer.go`): `bsr.Validate` runs before upload (an invalid recording is never uploaded), files are copied to the session's storage bucket through a `RecordingBucketSource` whose credentials are held in memory only, symlinks are refused, and scratch is discarded only after the bucket accepted every file. Errors are fixed classes with no credentials, names or paths. Not installed in the worker and no config option added; binding the bucket source to the storage plugin is a later slice. Refs #290, #259.
* recording: Add the worker `recordingSpecProvider` (`internal/daemon/worker/recording_spec.go`), an `ssh` `SpecProvider` that builds the BSR meta from the controller-authorised session and creates fresh per-session keys with the worker's `bsr` KMS wrapper; every missing dependency or key-creation failure refuses the session with fixed errors. `kms.Keys` now prints as `kms.Keys{redacted}` for every format verb. Not installed in the worker yet and no config field added. Refs #289, #259.
* event sinks: Add `internal/event/netsink`, which builds an `http` sink's pipeline (secret reference resolved, `httpsink` over the netguard guard, bounded best-effort `sinkqueue`; `Write` never blocks or errors). Syslog entries are wrapped as RFC 5424 messages; CA and client key material come from `file://` references. Not called by the event system: `http` and `syslog` sinks are still refused as not yet supported. Refs #55, #56.
* runbooks: Add `GRPCService` (`internal/daemon/controller/handlers/runbooks/grpc.go`), an adapter from the runbook definition service to the generated `RunbookServiceServer` for get, list and delete (script bodies are never returned, a missing runbook looks like forbidden, recursive list is refused). Create and update stay Unimplemented until the script source is decided. Not registered in the controller. Refs #279, #260.
* docs: `docs/runbooks.md` lists the (unregistered) runbook get/list/delete gRPC adapter and what remains. Refs #279.
* docs: `docs/event-sinks.md` describes `http` and `syslog` event sinks as delivered (fail closed without a registered factory). Refs #55, #56.
* recording: Add `installSSHRecording` (`internal/daemon/worker/ssh_recording_install.go`), which installs the ssh recording factory only when the scratch store, finalizer, spec provider and reporter all exist, and otherwise uninstalls it and emits one startup event naming the missing dependency classes (no ids, paths or secrets). `worker.New` calls it with no dependencies today because no production spec provider, finalizer or reporter is built yet, so recording-required sessions stay refused (fail closed). No config field added. Refs #291, #259.
* docs: `docs/ssh-session-recording.md` describes the worker recording install gate (fail closed until every dependency exists). Refs #291.
* access requests: Add the gRPC adapter `internal/daemon/controller/handlers/accessrequests` implementing the generated `AccessRequestServiceServer` over `accessrequest.Service`: the requester always comes from the authenticated actor (never the message), requests are visible only to their requester or an approver of the scope (others get not found), approve/deny/cancel require the current `version`, and revoke is refused as not yet supported. Not registered in the controller, so no endpoint accepts requests yet. Refs #18, #3.
* targets: Add the `KubernetesTargetAttributes` message (default_port and default_client_port only) to the targets API proto, oneof field 204, with regenerated SDK protobuf code. No handler accepts a `kubernetes` target yet and no session recording options are included, so nothing is enabled (Refs #25).
* perms: Add the `access-request` resource type (actions create, list, read, cancel, approve, deny, revoke; hyphenated spelling only). A wildcard type grant (`type=*`) never covers access requests, and `actions=*` grants do not cover them either, so every access-request action needs an explicit `type=access-request` grant. No API enforces these grants yet; the type is groundwork for the binding security decision on #322.
* docs: Record the binding security decision that runbook create and update take only the pinned reference and that definitions are unverified until a script hash is recorded, in `docs/rfc/runbooks.md` (Refs #279).
* docs: Record the binding security decision for the access-request API (explicit `access-request` grants only, no wildcard coverage, no self-approval, one shared service, fail-closed construction) in `docs/rfc/access-requests.md` (Refs #322).
* api: Add the Go SDK package `api/runbooks` (generated read and delete client plus the parameter and selector types; no create, update or list yet). The controller does not serve the runbooks API yet (#320), so calls fail closed (Refs #320).
* api: Add the Go SDK package `api/accessrequests` (generated create/read/list client plus hand-written approve, deny, cancel and revoke calls and create options). The controller does not serve the access-request API yet (#322), so calls fail closed (Refs #323).
* Runbooks: migration 118 lets `runbook_definition.script_sha256` hold the empty string (the explicit unverified state) while still rejecting any other malformed hash. Nothing creates unverified rows yet and run/approval refuse them (Refs #321).
* runbooks: Add an explicit `unverified` state to `runbook.StoredDefinition` (`NewUnverifiedStoredDefinition`, `Verified`, `WithPin` in `internal/runbook/repository.go`): a definition built from a pin only (full commit SHA and script path, no script bytes) has no script hash, `source.Verify` refuses its pin so run and approval binding fail closed, and changing the commit or path resets a verified definition to unverified. Nothing creates unverified definitions through an API yet (Refs #321).
* runbooks: `CreateRunbook` and `UpdateRunbook` on the (still unregistered) runbook gRPC adapter accept only a pin: commit SHA (full 40-hex), script path, metadata and parameter definitions; there is no script field and client-supplied `script_sha256` is ignored. Created definitions are unverified (run and approval binding refuse them) and changing the commit or path resets a definition to unverified. Nothing can run or approve an unverified definition until a verified-hash slice lands. Audit events carry the runbook id, commit SHA, parameter names and principal only (Refs #321).
* docs: `docs/access-requests.md` lists the (unregistered) access-request gRPC adapter and what remains. Refs #18.
* event: Correct the `HTTPSink` and `SyslogSink` comments in `internal/event/sink_type.go`: they said "not yet supported", but both are delivered when the netsink delivery factory is registered and fail closed without it. Comment-only change. Refs #55, #56.
* docs: `docs/ssh-session-recording.md` now states that the `session-recordings` export and download CLI commands exist but the open-source controller returns `Unimplemented` for them, so no playback or export is served by this build. Refs #14.
* runbooks: Add `VerifiedCallerResolver` (`internal/daemon/controller/handlers/runbooks/verified_caller.go`), the `CallerResolver` backed by `auth.Verify` with the global scope, refusing anonymous and recovery callers and returning a fixed error for every failure. It is not registered in the controller, so no runbooks endpoint changes. Refs #337, #320.
* api: Fix a missing closing brace in the runbooks entry of `internal/api/genapi/input.go` that made the package (and `build, vet and gofmt` CI) fail to parse on main. No generated output or API behaviour changes.
* access requests: Add `VerifiedActorResolver` (`internal/daemon/controller/handlers/accessrequests/verified_actor.go`), the `ActorResolver` backed by `auth.Verify`: the actor id comes from the verified result, and `CanApprove` is true only when `auth.Verify` itself authorizes `approve` on the request's stored scope (an authenticated user without the grant resolves to an actor that cannot approve). Anonymous and recovery callers are refused with a fixed reason. `Actor.Grants` is left empty, so approval fails closed until grants are supplied. It is not registered in the controller. Refs #338, #322.
* worker: Add the `SshSessionInput` proto message (session id, connection id, target id, upstream address, pinned host keys, host CAs, recording flag, expiration; no credential fields) and `ssh.DecodeSessionInput`, installed at worker startup as the ssh handler's input decoder. It refuses a missing or wrongly typed message, an empty or invalid host key policy, an empty or oversized field and a missing expiration, with fixed reasons that never carry key material. The controller does not populate the message yet (#347) and the message carries no credential, so no ssh session can be relayed yet. Refs #345.
* worker: Add `NewSessionBucketSource` (`internal/daemon/worker/recording_bucket_source.go`), a fail-closed `RecordingBucketSource` over controller-provided bucket lookup and opener functions; any missing piece yields a fixed-reason error and the credential is redacted from formatting. Not yet installed in the SSH recording path. Refs #348.
* docs: `docs/ssh-credential-injection.md` now documents the worker `SshSessionInput` message and its fail-closed decoder, and states that the controller does not populate it yet (Refs #1, #347).
* docs: `docs/access-requests.md` lists the explicit-only `access-request` grants and the (unserved) `api/accessrequests` SDK client. Refs #18.
* docs: `docs/ssh-session-recording.md` lists the fail-closed session bucket source and states that it is not installed yet. Refs #348.
* docs: `docs/kubernetes-target.md` lists the merged `KubernetesTargetAttributes` proto message and states that no handler uses it yet. Refs #25.
* docs: `docs/runbooks.md` lists the `auth.Verify`-backed caller resolver and the `api/runbooks` SDK client. Refs #320.
* targets: Add the `kubernetes` target handler (`internal/daemon/controller/handlers/targets/kubernetes`): port validation (default_port defaults to 443) and attribute mapping, with no recording or credential options. It is not imported by the controller binary yet, so kubernetes targets still cannot be created; registration lands with its service-level database tests. Refs #336, #25.
* worker: Add `sshFinalizeReporter` (`internal/daemon/worker/ssh_finalize_reporter.go`), the production `FinalizeReporter` for ssh recordings: one system event per finalisation with the session id, upload status and attempts only (no error text). It is not yet wired into the recording factory, so nothing is enabled (Refs #259).
* notifier: Add `buildNotifier` (`internal/daemon/controller/notifier_wiring.go`), which builds the notifier fan-out from the configured destinations and fails closed with a fixed error (no URL or secret) on any invalid destination or unresolvable secret. It is not called at startup and the `notifier` config guard stays, so nothing is enabled; hand-off to the access-request service lands with #322. Refs #346.
* worker: Add the `RecordingBucket` message (`recording_bucket`, secret-classified) to the `LookupSession` response and `NewLookupSessionBucketLookup` (`internal/daemon/worker/recording_bucket_lookup.go`), which reads it into the redacting `SessionBucketRef` and fails closed on any missing piece. The controller does not populate the field yet and nothing installs the lookup, so recording-required sessions are still refused. Refs #363.
* targets: Add migration 119 with the `host_key_policy_keys` and `host_key_policy_cas` columns on `target_ssh` (bounded to 16 entries and a total size limit, default empty) and a sqltest. Storage only: no proto, domain getter or API accepts the policy yet, so nothing is enabled. Refs #362.
* targets: Add `BuildSessionInput` (`internal/daemon/controller/handlers/targets/ssh/session_input.go`), the controller-side builder of the ssh `SshSessionInput` worker argument. It fails closed on missing ids, a bad address, no expiration or an empty/invalid host key policy (no trust on first use) and is round-trip tested against the worker decoder. `AuthorizeSession` does not call it yet, so nothing is enabled. Refs #347.
* connect: Add a kind-free end-to-end test of the `boundary connect kube` client half (brokered credential to private kubeconfig to a TLS-verified request against a fake API server). Test only; no behaviour change. Refs #339.
* docs: `docs/ssh-credential-injection.md` describes the worker `injectauth` library (password, private key with passphrase, certificate; fail-closed) and states it is not yet reachable from any target. Refs #7.
* worker: Add a test that every failure path of `injectauth.AuthMethods` returns an error carrying no password, passphrase, key or certificate bytes. Test only. Refs #7.
* worker: Add a test that the kubernetes proxy relay forwards the client's Authorization header verbatim and injects no other credential or impersonation header. Test only. Refs #26.
* iam: Migration 120 adds `access-request` and `runbook` to the allowed grant resource types (`iam_grant_resource_enm`), so a role can hold an explicit grant for them; before this no such grant could be stored. `type=*` and `actions=*` still never cover them. Refs #338, #322, #320.

* targets: Add tests that the ssh session input carries no credential-like field and that oversized fields are refused. Refs #347.
* docs: `docs/ssh-session-recording.md` no longer says the session bucket lookup is missing; it states that the lookup exists and the opener and installation do not. Refs #348.
* targets: Add a test that the client-facing `SessionAuthorization` message has no bucket or storage field, guarding that the recording bucket credential only reaches the requesting worker. Refs #365.
* docs: `docs/kubernetes-target.md` lists the merged `kubernetes` target handler library and states that it is not imported by the controller binary. Refs #339.
* runbooks: Migration 120 adds `runbook` to `iam_grant_resource_enm`, so a role grant such as `ids=*;type=runbook;actions=read,list,delete` can be stored (before, it failed with a foreign key violation). The runbook caller resolver now asks `auth.Verify` for the list action recursively from global, so a user's grants in every scope are loaded and a user without a runbook grant gets a refusal (403) instead of being reported as unauthenticated; project-scoped grants cover only their project. Covered by `TestRunbookAPI_EndToEnd` against a real controller. Refs #320.
* test: Add a guard that the kubernetes target subtype and handler are not linked into the boundary binary until registration is deliberately enabled. Test only. Refs #336.
* targets: Add tests guarding that ssh targets accept only the `brokered` credential purpose and refuse `enable_session_recording` and `storage_bucket_id` on create and update until the worker enforces them. Test only. Refs #5, #11.
* docs: `docs/ssh-credential-injection.md` lists the merged `BuildSessionInput` builder and the host key policy columns (migration 119) and states that nothing sends or accepts a policy yet. Refs #347, #362.
* docs: `docs/ssh-session-recording.md` explains which dependency classes the worker install gate reports as missing (Refs #259). Docs only.
* docs: `docs/access-requests.md` describes `VerifiedActorResolver` and the exact approve grant it honours (Refs #338). Docs only.
* worker: Pass the ssh recording scratch store to `installSSHRecording` (`sshRecordingDepsFor`); the factory stays uninstalled and recording-required sessions stay refused until the finalizer, BSR KMS wrapper and reporter exist (Refs #259).
* worker: Supply the `sshFinalizeReporter` to the ssh recording install dependencies, so the startup event no longer names `reporter` as missing. The finalizer and the spec provider still do not exist, so the factory stays uninstalled and recording-required sessions are still refused. Refs #259.
* docs: `docs/runbooks.md` now states that pin-only create/update exist in the gRPC adapter but are not served by the controller wrapper, that definitions are `unverified` and that run is always refused (Refs #321). Docs only.
* access requests: Add `VerifiedActorResolver` (`internal/daemon/controller/handlers/accessrequests/verified_actor.go`), an `auth.Verify`-backed `ActorResolver`: the actor id comes from the verified result and `CanApprove` only from an explicit `approve` grant on the request scope (wildcards never qualify). Not registered in the controller yet (Refs #338).
* targets: Add the ssh target host key policy storage fields (`host_key_policy_keys`, `host_key_policy_cas`) and the domain methods `HostKeyPolicy` / `SetHostKeyPolicy`. Migration 121 turns the migration 119 columns into one bounded, newline-joined text value per list and recreates `target_all_subtypes` so every target lookup reads the policy back. The policy is validated on write and again on read (no wildcards, at most 16 entries, no duplicates) and any inconsistent stored value is an error. No API accepts it yet.
* kubernetes worker: Add the `KubernetesSessionInput` proto (`internal/proto/controller/servers/services/v1/kubernetes_session_input.proto`, non-secret fields only) and a fail-closed decoder (`internal/daemon/worker/proxy/kube/session_input.go`) that rejects missing ids, an empty CA bundle, an empty server name or a non-`host:port` address. The decoder is installed as the worker's input decoder; the controller does not send this input yet, so kubernetes sessions stay refused until it does (Refs #396).
* config: Add the `access_requests` stanza (`internal/cmd/config/access_requests.go`). It is disabled by default; when enabled it requires a positive `max_ttl`. `default_ttl` and `require_justification` are rejected as not yet supported because no approval code enforces them yet. The policy builder (`newAccessRequestPolicy`) is not called by the controller yet, so the access-request API stays unregistered (Refs #400).
* kubernetes target: Add nullable `ca_certificate` and `tls_server_name` columns (migration 122) with sqltests for their bounds; nothing reads or writes them yet, so kubernetes sessions stay refused (Refs #405).
* worker rule sets: Add the `SessionRuleSets` proto (`internal/proto/controller/servers/services/v1/session_rule_sets.proto`, non-secret: compiled sets, set hashes, rule ids) and a fail-closed verifier (`internal/daemon/worker/proxy/rulesets`) that caps the set count and sizes, refuses unknown, duplicate or missing required kinds, malformed hashes and any hash mismatch, and returns fixed errors with no pattern text. Not called by any session yet, so no session is affected (Refs #407).
* kubernetes target: Add the TLS trust validators for the stored API server settings (`internal/target/kubernetes/tls_material.go`). `validateCACertificate` accepts only a non-empty PEM bundle of X.509 CERTIFICATE blocks that parse (no private keys, other PEM blocks or trailing data, at most 64 KiB); `validateTLSServerName` accepts only a plain DNS name (no wildcard, scheme, port or IP literal). Nothing calls them yet: the storage columns, domain fields and API (Refs #405) are not part of this slice.
* worker recording: Add the non-secret bucket descriptor fields `bucket_name`, `bucket_prefix` and `storage_plugin_id` to the `RecordingBucket` message in `LookupSession` (`internal/proto/controller/servers/services/v1/session_service.proto`), and `SessionBucketRef` carries them. `NewLookupSessionBucketLookup` now refuses a response without the descriptor, so the session fails closed until the controller populates it (Refs #399).
* ssh recording docs: `docs/ssh-session-recording.md` now says the worker install wiring is merged (`internal/daemon/worker/ssh_recording_install.go`) and that the factory stays uninstalled until the finalizer and spec provider exist, instead of listing the wiring as missing (Refs #14).
* ssh docs: `docs/ssh-credential-injection.md` now says that the host key policy storage fields and domain getters exist (#362) and that migration 121 made the columns bounded text, and that the supported credential types are worker-side only and not requestable from a target yet (Refs #9).
* kubernetes docs: `docs/kubernetes-target.md` now states that the worker session input decoder is installed and that sessions stay refused until the controller sends a `KubernetesSessionInput` (#397), replacing the outdated "decoder not installed" note (Refs #339).
* worker ssh: `SshSessionInput` carries an optional encrypted `injected_credential` (an `SshInjectedCredential` with username and password, decrypted by the worker with the assigned `DecryptFn`). `DecodeSessionInput` installs it as `SessionConfig.Credential` and refuses the session when the payload is oversized, undecryptable, or missing a username or password; errors never echo the values. Nothing populates the field yet (the controller slice, #397-style follow-up for ssh, and the API still rejects the injected purpose), so no session is affected (Refs #418).
* event sinks: Add `internal/event/otlpjson`, a library that encodes log records as an OTLP/HTTP JSON `ExportLogsServiceRequest` (string nanosecond timestamps, sorted attributes, bounded record count and size) and posts it over TLS only, refusing plain http, URLs with credentials, a nil client and any non-2xx reply with a fixed error that does not echo the collector body. Not wired: no `otlp` sink type exists yet, so nothing exports. Refs #57.
* rule sets: add `internal/daemon/controller/rulesource`, an in-memory holder of the compiled masking and guardrails rule sets. A reload compiles every source and replaces the snapshot only when all compile; otherwise the previous snapshot is kept and a fixed error is returned. Nothing calls it yet, so AuthorizeSession still sends no rule set and sessions that need one stay refused (Refs #410).
* guardrails: add `EncodeRules`, `DecodeRules` and `HashRules` (`internal/guardrails/wire.go`), the versioned canonical JSON wire format for a set of guardrail rules. Decoding is strict (unknown fields, unknown version, trailing data, oversized input, duplicate ids and too many rules are refused with fixed errors that never echo the pattern or message), and decoded rules must still pass `Compile`. Library only: nothing calls it, so no session is affected (Refs #441).
* masking: add `EncodeRules`, `DecodeRules` and `HashRules` (`internal/masking/wire.go`), the versioned canonical JSON wire format for a set of masking rules. Decoding is strict (unknown fields, unknown version, trailing data, oversized input, duplicate ids and too many rules are refused with fixed errors that never echo the pattern or replacement), and decoded rules must still pass `Compile`. Library only: nothing calls it, so no session is affected (Refs #440).
* event: add the `otlp` sink type and its `otlp` stanza (https only, secret-reference headers, batch size, timeout, best-effort delivery) with fixed-reason validation. Config that names an `otlp` sink is refused with "otlp sink: not yet supported" until the OTLP/HTTP JSON delivery factory is registered (Refs #451, slice of #431).
* event: the `otlp` sink now delivers. `internal/event/otlpsink` posts each batch as one OTLP/HTTP JSON logs request to `<url>/v1/logs` over the guarded https transport, with the configured headers, batching and retry from the sink queue, and a non-2xx reply counts as a failed delivery. Registered through the network sink factory (Refs #452, slice (b) of #431).
* worker recording: `SessionBucketRef.Release` overwrites the per-session bucket credential, and the session bucket source calls it as soon as the opener returns (success or failure), so the credential is not kept in memory after the bucket is opened. Openers must copy any bytes they keep. No opener is installed yet, so recording-required sessions stay refused (Refs #455).
* worker ssh: add `TestHandleSession_InjectedPasswordNeverReachesClient` (`internal/daemon/worker/proxy/ssh/injected_password_leak_test.go`), a test-only check that a client with no credential reaches the fake upstream with the injected password exactly once and that the password never appears in any byte the client receives. No runtime change (Refs #419).
* ssh host key policy: add `hostkeypolicy.NewChange`, which builds the audit payload for a host key policy change (target id and SHA-256 fingerprints of the previous and new pinned keys and host CAs only, no key bodies or comments) and reports no change when the policy is unchanged. Library only: nothing emits the event yet (Refs #446, slice c of #364).
* rule sets: add `rulesource.Holder.SessionRuleSets`, which builds the `SessionRuleSets` payload (kind, compiled set, hash) for the kinds a target requires from the current snapshot, failing closed on an unknown or duplicate kind and on a required kind with no loaded set. Nothing calls it yet and no session receives a rule set from it (Refs #443, controller slice b).
* docs: `docs/kubernetes-target.md` now lists the stored CA bundle and TLS server name columns (migration 122) and their validators, and says they are not used by any API or controller code yet (Refs #339).
* kubernetes target: add the stored `ca_certificate` and `tls_server_name` fields to the store message and `Target.TLSTrust`/`SetTLSTrust`, validated (public CERTIFICATE PEM only, plain DNS name) on every write and read. Not accepted by the API yet (Refs #405).
* ssh targets: AuthorizeSession now refuses (no session created, fixed error) an ssh target that has injected credentials or session recording enabled but no valid host key policy, per the security decision on #347. Targets with neither feature, and other target types, are unchanged. The worker handler argument is not delivered yet (Refs #347).
* rule sets: add the optional `session_rule_sets` field to the worker-facing `LookupSessionResponse` (proto and generated code only). Nothing populates or reads it yet, so required targets stay refused. ([#443](https://github.com/paktek123/hadd/issues/443))
* docs: `docs/data-masking.md` and `docs/guardrails.md` now list the merged rule set wire format, holder, proto field and worker verifier, and say delivery is not merged and the config stanzas stay rejected (Refs #87, #88). Docs only.
* docs: `docs/access-requests.md` status corrected: the API is registered when the `access_requests` stanza is enabled and valid, the CLI and SDK work against it, and the `notifier` stanza is accepted (Refs #322). Docs only.
* docs: `docs/ssh-host-key-policy.md` now documents the merged AuthorizeSession host key policy gate and says the controller does not yet fill `SshSessionInput` (Refs #347). Docs only.
* docs: `docs/rfc/data-masking.md` and `docs/rfc/guardrails.md` now list which rule set delivery pieces exist on main (wire format, controller holder, proto field, worker verifier, rejected config stanza) and which do not. Docs only (Refs #87, #88).
* worker recording: add `TestRecordingBucketFieldClassification`, a test-only check that the `RecordingBucket` credential and the `recording_bucket` field of `LookupSessionResponse` are classed `secret` (redacted in events) and the bucket descriptor fields are `public`. No runtime change (Refs #454).
* worker ssh: add `GuardrailsInputFromRuleSets` (`internal/daemon/worker/proxy/ssh/guardrailsrulesets.go`), which verifies a delivered guardrails rule set (size caps, hash recomputed from the bounded wire decode) and builds the session's guardrail rules, refusing the session with a fixed error when a required set is missing, undecodable or hash-mismatched. Nothing calls it yet: the controller does not deliver rule sets, so sessions that require guardrails stay refused (Refs #409).
* worker ssh: add `MaskingInputFromRuleSets` (`internal/daemon/worker/proxy/ssh/maskingrulesets.go`), which verifies a delivered `SessionRuleSets` (size caps, hash recomputed from the bounded wire decode) and builds the session's masking rules, refusing the session with a fixed error when a required set is missing, undecodable or hash-mismatched. Nothing calls it yet: the controller does not deliver rule sets, so sessions that require masking stay refused (Refs #408).
* docs: add `docs/rfc/notifications-email.md`, the RFC for an SMTP `email` notifier sender with the security safeguards decided on #476, and link it from `docs/notifier.md`. Docs only: `type = "email"` is still rejected (Refs #476).
* notifier: add `notify.NewKindFilter` and an optional `Kinds` allow-list on `sender.Destination`, so a destination can receive only selected access request kinds (requested, approved, denied, expired, cancelled). Empty means all kinds; an unknown or duplicate kind fails `BuildFanOut` with a fixed error. The HCL key is not accepted yet, so no configuration can set it (Refs #474).

## 0.21.3 (2026/04/28)

### New and Improved

* Added support for IBM Passport Advantage Online licensing. You can now use PAO to enable Boundary Enterprise.
* Added support for new `debug` flag to expose pprof endpoints for debugging purposes. ([PR](https://github.com/hashicorp/boundary/pull/6644))
* Updated internal dependencies.

### Security

* Resolved a vulnerability (CVE-2026-7776) that could lead to a denial-of-service condition during TLS handshakes. For more information, refer to [Boundary Workers Vulnerable to Denial of Service During TLS Handshake](https://discuss.hashicorp.com/t/hcsec-2026-11-boundary-workers-vulnerable-to-denial-of-service-during-tls-handshake/77403).
* Updated jackc/pgx/v5 dependency to v5.9.2 to address GHSA-j88v-2chj-qfwx, GO-2026-4771, GO-2026-4772, and GHSA-9jj7-4m8r-rfcm ([PR](https://github.com/hashicorp/boundary/pull/6607), [PR](https://github.com/hashicorp/boundary/pull/6617))
* Updated Azure/go-ntlmssp dependency to v0.1.1 to address GHSA-pjcq-xvwq-hhpj ([PR](https://github.com/hashicorp/boundary/pull/6625))

## 0.21.2 (2026/04/06)

### New and Improved

* cli: Added optional flags `-sort-by` and `-sort-direction` to `boundary search`. These flags can be used to control sorting when searching the client cache and the resource is `sessions` or `targets`. ([PR](https://github.com/hashicorp/boundary/pull/6383))
* The client cache search API now supports the `sort_by` and `sort_direction` query parameters when searching `sessions` or `targets`. ([PR](https://github.com/hashicorp/boundary/pull/6383))

## 0.21.1 (2026/02/10)

### Security

* Go version bumped to 1.25.7 to address CVE-2025-61730 ([PR](https://github.com/hashicorp/boundary/pull/6409))
* Go Cryptography dependency update to address CVE-2025-58181 and CVE-2025-47914
  ([PR](https://github.com/hashicorp/boundary/pull/6272))

## 0.21.0 (2025/12/11)

### New and Improved

* Vault LDAP has been added as a credential provider ([PR](https://github.com/hashicorp/boundary/pull/6222))
* Added support for host key verification when connecting to an SSH target by
  providing a `known_hosts` file. ([PR](https://github.com/hashicorp/boundary/pull/6263))
* Added new credential type for password. ([PR](https://github.com/hashicorp/boundary/pull/6207))
* ui: Optimized loading of table filters and improved table search support ([PR](https://github.com/hashicorp/boundary-ui/pull/3053))
* cli: `boundary connect` will close unused sessions when there is no longer a
  connection being actively proxied. This behavior can be modified via the
  `-inactive-timeout=<duration>` command-line argument ([PR](https://github.com/hashicorp/boundary/pull/6232))
* cli: `boundary connect redis` can now consume password credentials ([PR](https://github.com/hashicorp/boundary/pull/6213))
* AWS KMS credential handling now allows the use of shared credential files.
  Additionally, the `default` profile is now included in the credential chain
  by default if it exists. ([PR](https://github.com/hashicorp/boundary/pull/6286))

### Bug fixes

* ui: Show username for OIDC auth method in user menu ([PR](https://github.com/hashicorp/boundary-ui/pull/2930))
* `boundary connect rdp` no longer opens a new window for each call on mac. ([PR](https://github.com/hashicorp/boundary/pull/6232))
* Removed the error log during RDP basic settings exchange: When you connect to
  an RDP target using the built-in Windows Remote Desktop Connection app. ([PR](https://github.com/hashicorp/boundary/pull/6136))

## 0.20.3 (2026/04/30)

### New and Improved
* Added support for new `debug` flag to expose pprof endpoints for debugging purposes. ([PR](https://github.com/hashicorp/boundary/pull/6644))

### Security

* Resolved a vulnerability (CVE-2026-7776) that could lead to a denial-of-service condition during TLS handshakes. For more information, refer to [Boundary Workers Vulnerable to Denial of Service During TLS Handshake](https://discuss.hashicorp.com/t/hcsec-2026-11-boundary-workers-vulnerable-to-denial-of-service-during-tls-handshake/77403).
* Updated jackc/pgx/v5 dependency to v5.9.2 to address GHSA-j88v-2chj-qfwx, GO-2026-4771, GO-2026-4772, and GHSA-9jj7-4m8r-rfcm ([PR](https://github.com/hashicorp/boundary/pull/6607), [PR](https://github.com/hashicorp/boundary/pull/6617))
* Updated Azure/go-ntlmssp dependency to v0.1.1 to address GHSA-pjcq-xvwq-hhpj ([PR](https://github.com/hashicorp/boundary/pull/6625))

## 0.20.2 (2026/02/10)

### Security

* Go version bumped to 1.25.7 to address CVE-2025-61730 ([PR](https://github.com/hashicorp/boundary/pull/6409))
* Go Cryptography dependency update to address CVE-2025-58181 and CVE-2025-47914
  ([PR](https://github.com/hashicorp/boundary/pull/6272))

## 0.20.1 (2025/11/03)

### New and Improved

* Added a complete IBM Key Protect wrapper implementation with configuration options and KMS client integration ([PR](https://github.com/hashicorp/go-kms-wrapping/pull/292))

## 0.20.0 (2025/09/25)

### New and Improved

* Update cap/ldap pkg to latest version to address possible concurreny issue ([PR](https://github.com/hashicorp/boundary/pull/6107))
* Added support for RDP targets and RDP credential injection for connecting to
  Windows machines. RDP credential injection supports both NTLM and Kerberos
  authentication.
* Added new credential type for username, password, and domain credentials.
* cli: Added `boundary connect mysql` command for connecting to MySQL targets.
  This new helper command allows users to authorize sessions against MySQL
  targets and automatically invoke a MySQL client with the appropriate
  connection parameters and credentials.
* cli: Added `boundary connect mongo` command for connecting to MongoDB targets.
  This new helper command allows users to authorize sessions against MongoDB
  targets and automatically invoke a MongoDB client with the appropriate
  connection parameters and credentials.
* Adds support to parse User-Agent headers and emit them in telemetry events
  ([PR](https://github.com/hashicorp/boundary/pull/5645)).
* cli: Added `boundary connect cassandra` command for connecting to Cassandra targets.
  This new helper command allows users to authorize sessions against Cassandra
  targets and automatically invoke a Cassandra client with the appropriate
  connection parameters and credentials. Currently only username/password credentials are automatically attached.
* cli: Added `boundary connect redis` command for connecting to Redis targets.
  This new helper command allows users to authorize sessions against Redis
  targets and automatically invoke a Redis client with the appropriate
  connection parameters and credentials. Currently only username/password credentials are automatically attached.
* ui: Improved load times for resource tables with search and filtering capabilities by replacing indexeddb for local data storage with sqlite (WASM) and OPFS ([PR](https://github.com/hashicorp/boundary-ui/pull/2984))

### Bug fixes
* ui: Fixed rendering bug where header for the Host details page rendered multiple times ([PR](https://github.com/hashicorp/boundary-ui/pull/2980))
* ui: Fixed bug where worker tags could not be removed when creating a new worker ([PR](https://github.com/hashicorp/boundary-ui/pull/2928))

### Deprecations/Changes

* Modified parsing logic for various IP/host/address fields across Boundary.
  Notably, for some fields, Boundary previously required bracket-enclosed
  IPv6 addresses (eg: `[::1]`). With this change, if the provided address is
  just an IPv6 literal, enclosing the address in brackets is not valid.
  Additionally, an input address containing an IPv6 literal may be modified by
  Boundary to conform with RFC 5952.
  ([PR](https://github.com/hashicorp/boundary/pull/5599))

## 0.19.5 (2026/04/30)

### New and Improved
* Added support for new `debug` flag to expose pprof endpoints for debugging purposes. ([PR](https://github.com/hashicorp/boundary/pull/6644))

### Security

* Resolved a vulnerability (CVE-2026-7776) that could lead to a denial-of-service condition during TLS handshakes. For more information, refer to [Boundary Workers Vulnerable to Denial of Service During TLS Handshake](https://discuss.hashicorp.com/t/hcsec-2026-11-boundary-workers-vulnerable-to-denial-of-service-during-tls-handshake/77403).
* Updated jackc/pgx/v5 dependency to v5.9.2 to address GHSA-j88v-2chj-qfwx, GO-2026-4771, GO-2026-4772, and GHSA-9jj7-4m8r-rfcm ([PR](https://github.com/hashicorp/boundary/pull/6607), [PR](https://github.com/hashicorp/boundary/pull/6617))
* Updated Azure/go-ntlmssp dependency to v0.1.1 to address GHSA-pjcq-xvwq-hhpj ([PR](https://github.com/hashicorp/boundary/pull/6625))

## 0.19.4 (2026/02/10)

### Security

* Go version bumped to 1.25.7 to address CVE-2025-61730 ([PR](https://github.com/hashicorp/boundary/pull/6409))
* Go Cryptography dependency update to address CVE-2025-58181 and CVE-2025-47914
  ([PR](https://github.com/hashicorp/boundary/pull/6272))

## 0.19.3 (2025/07/10)
### New and Improved

* cli: Added `boundary connect mysql` command for connecting to MySQL targets.
  This new helper command allows users to authorize sessions against MySQL
  targets and automatically invoke a MySQL client with the appropriate
  connection parameters and credentials.
* Adds support to parse User-Agent headers and emit them in telemetry events
  ([PR](https://github.com/hashicorp/boundary/pull/5645)).

* Improved grants system performance by refactoring the IAM data model. In the previous version, Boundary always fetches all grants and grant scopes of a user to perform permissions checks. This refactor
   allows Boundary to only fetch the grants and grant scopes that are relevant to the current request, significantly improving performance for users with large numbers of roles and grant scopes.
  ([PR](https://github.com/hashicorp/boundary/pull/5846))

* ui: Sorting functionality added to aliases, groups, roles, scopes, targets, session recordings, sessions, users, auth methods, credential stores, and host catalogs resource tables.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2773))

### Bug fixes

* Fixed the `children` grant scope not behaving properly with `list-resolvable-aliases` ([PR](https://github.com/hashicorp/boundary/pull/5869/files)) ([PR](https://github.com/hashicorp/boundary/pull/5846))
* Fixed [issue 5003](https://github.com/hashicorp/boundary/issues/5003) where resource ID grants were prioritized over `ids=*` grants, causing grants to be overly restrictive under some circumstances. ([PR](https://github.com/hashicorp/boundary/pull/5877))

### Deprecations/Changes

* Modified parsing logic for various IP/host/address fields across Boundary.
  Notably, for some fields, Boundary previously required bracket-enclosed
  IPv6 addresses (eg: `[::1]`). With this change, if the provided address is
  just an IPv6 literal, enclosing the address in brackets is not valid.
  Additionally, an input address containing an IPv6 literal may be modified by
  Boundary to conform with RFC 5952.
  ([PR](https://github.com/hashicorp/boundary/pull/5599))

* Redundant grant scopes are no longer allowed. For example, if an org scope inherits a grant from the global scope, you cannot apply the same grant directly to the org scope. Passing the `-repair` flag to the `boundary database migrate` command will find and remove any redundant grant scopes in the database.
  ([PR](https://github.com/hashicorp/boundary/pull/5846))

## 0.19.2 (2025/05/08)
### New and Improved

* ui: Populate subject for OIDC account name displays.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2757)).
* ui: Improved performance when initially fetching large sets of resources.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2752)).
* ui: Improved search & filtering behavior when using search field.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2735)).

### Bug fixes

* Fixed an issue in the worker where closing an SSH channel failed to exit a
  loop, which would cause a massive spike in CPU usage over time. This change
  only affects Enterprise.
* ui: Fix an issue where the user could not change the key_type of a
  Vault SSH Certificate credential library.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2790)).

## 0.19.1 (2025/03/04)
### New and Improved

* Adds support for Azure Virtual Machine Scale Sets in the Azure plugin
  ([PR](https://github.com/hashicorp/boundary-plugin-azure/pull/22)).

## 0.19.0 (2025/02/10)
### New and Improved

* Introduces soft-delete for users within the client cache.
  ([PR](https://github.com/hashicorp/boundary/pull/5173)).
* GCP dynamic host catalog: Add dynamic host catalog support for
  discovering GCP Compute Engine VM Instances.
  ([PR](https://github.com/hashicorp/boundary/pull/5229)).
* The worker domain has been refactored to create clear domain functions for worker operations, improve readability and
maintainability of worker queries, and improve DB performance. ([PR](https://github.com/hashicorp/boundary/pull/5338)).
* Adds support for dual-stack networking for AWS operations.
  ([PR](https://github.com/hashicorp/boundary-plugin-aws/pull/52))
  * **Note**: As a consequence of updating AWS SDK dependencies to enable
    dual-stack support, this Boundary release may consume more memory. From our
    testing, the increase seems to be around 1.6x, however this
    may vary depending on your deployment architecture.
* The worker <-> controller communications have been refactored to improve performance
  and reliability at large scale. Workers older than v0.19.0 will remain supported
  until the release of v0.20.0, in accordance with
  [our worker/controller compatiblity policy](https://developer.hashicorp.com/boundary/docs/enterprise/supported-versions#control-plane-and-worker-compatibility).
* Add concurrency limit on the password hashing of all password auth methods.
  ([PR](https://github.com/hashicorp/boundary-plugin-aws/pull/5437)).

  This avoids bursty memory and CPU use during concurrent password auth method
  authentication attempts. The number of concurrent hashing operations
  can be set with the new `concurrent_password_hash_workers` configuration
  value in the controller stanza, or the new
  `BOUNDARY_CONTROLLER_CONCURRENT_PASSWORD_HASH_WORKERS` environment variable.
  The default limit is 1.
* ui: Improve worker filter workflow for targets, vault credential-stores, and storage-buckets. ([PR](https://github.com/hashicorp/boundary-ui/pull/2614)).

### Bug fixes

* Fix bug in applying BOUNDARY_MAX_RETRIES for boundary cli. Previously
  setting this environment variable would result in a max retries of 2,
  regardless of the value set.
  ([PR](https://github.com/hashicorp/boundary/pull/5385)).
* Fix bug in parsing IPv6 addresses. Previously setting a target address or the
  initial upstream address in the config file would result in a malformed value.
  ([PR](https://github.com/hashicorp/boundary/pull/5221)).
* Fix an issue where, when starting a session, the connection limit always displays 0.
  ([PR](https://github.com/hashicorp/boundary/pull/5396)).
* Fix bug which caused the `children` keyword not to apply the appropriate
  permissions for a number of resources.
    ([PR](https://github.com/hashicorp/boundary/pull/5418)).
* Fix bug where database transactions were not using the correct reader & writer functions
  and context.
    ([PR](https://github.com/hashicorp/boundary/pull/5522)).
* Remove unnecessary subquery from alias refresh
    ([PR](https://github.com/hashicorp/boundary/pull/5481)).

### Security

* Go Networking dependency update to address CVE-2024-45338 and GO-2024-3333
    ([PR])(https://github.com/hashicorp/boundary/pull/5405).
* Go Cryptography dependency update to address CVE-2024-45337
    ([PR](https://github.com/hashicorp/boundary/pull/5354)).

## 0.18.3 (2025/02/10) (Enterprise only)
### Bug fixes

* Fix bug where database transactions were not using the correct reader & writer functions
  and context.
    ([PR](https://github.com/hashicorp/boundary/pull/5522)).
* Remove unnecessary subquery from alias refresh
    ([PR](https://github.com/hashicorp/boundary/pull/5481)).

### Security

* Go Networking dependency update to address CVE-2024-45338 and GO-2024-3333
    ([PR])(https://github.com/hashicorp/boundary/pull/5406).
* Go Cryptography dependency update to address CVE-2024-45337
    ([PR](https://github.com/hashicorp/boundary/pull/5365)).

## 0.17.4 (2025/02/10) (Enterprise only)
### Bug fixes

* Fix bug where database transactions were not using the correct reader & writer functions
  and context.
    ([PR](https://github.com/hashicorp/boundary/pull/5522)).
* Remove unnecessary subquery from alias refresh
    ([PR](https://github.com/hashicorp/boundary/pull/5481)).

### Security

* Go Networking dependency update to address CVE-2024-45338 and GO-2024-3333
    ([PR])(https://github.com/hashicorp/boundary/pull/5528).
* Go Cryptography dependency update to address CVE-2024-45337
    ([PR](https://github.com/hashicorp/boundary/pull/5366)).

## 0.18.2 (2024/12/12)
### Bug fixes

* Fixed an issue where session recordings would fail when large numbers of
  sessions were created around the same time. ([PR](https://github.com/hashicorp/boundary-plugin-aws/pull/55))
* Fixed an issue where the controller would incorrectly handle HTTP requests
  and stop prematurely. ([PR](https://github.com/hashicorp/boundary/pull/5304))

## 0.17.3 (2024/12/12)
### Bug fixes

* Fixed an issue where session recordings would fail when large numbers of
  sessions were created around the same time. ([PR](https://github.com/hashicorp/boundary-plugin-aws/pull/55))
* Fixed an issue where the controller would incorrectly handle HTTP requests
  and stop prematurely. ([PR](https://github.com/hashicorp/boundary/pull/5304))

## 0.18.1 (2024/11/21)
### New and Improved

* Delete terminated sessions in batches to avoid long running jobs.
  ([PR](https://github.com/hashicorp/boundary/pull/5201))

### Bug fixes

* Fix an issue where users would lose access to managed groups if
  there are more than 10,000 managed groups in the auth method used.
  ([PR](https://github.com/hashicorp/boundary/pull/5242))
* Fix an issue where only the first 10,000 members of a managed group
  are returned when getting the managed group, and a similar issue where
  only the first 10,000 managed groups an account is part of is included
  when getting the account.
  ([PR](https://github.com/hashicorp/boundary/pull/5245))

## 0.18.0 (2024/10/01)
### New and Improved

* Add support for dynamic host catalog plugins running in Boundary workers:
  Boundary plugins that handle dynamic host catalog operations (such as the
  [AWS](https://github.com/hashicorp/boundary-plugin-aws/tree/main/plugin/service/host)
  and [Azure](https://github.com/hashicorp/boundary-plugin-azure) plugins) can
  now run on workers. ([PR](https://github.com/hashicorp/boundary/pull/5137))

* Dynamic host catalogs worker filter support (Enterprise and HCP Boundary
  only): Operators can now set a worker filter when creating a dynamic host
  catalog. When set, all of the plugin requests will be sent to the matching
  worker for processing. ([PR](https://github.com/hashicorp/boundary/pull/5137))

* AWS dynamic host catalogs `AssumeRole` authentication support: Operators can
  now set-up AWS dynamic host catalogs using Amazon's `AssumeRole`
  authentication paradigm by providing a valid Role ARN when creating the host
  catalog. ([PR](https://github.com/hashicorp/boundary/pull/5137) and
  [PR](https://github.com/hashicorp/boundary-plugin-aws/pull/49))

* Improved MinIO storage plugin compatibility with other services by dropping
  the checksum headers in `PutObject`.
  ([PR](https://github.com/hashicorp/boundary-plugin-minio/pull/23))

* ui: Add UI support for searching and pagination of aliases.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2498))

* ui: Add UI support for filtering and pagination of session recordings.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2502))

* ui: Improve multi-scope grants select/deselect process.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2435))

### Bug Fixes

* Prevented a data-race in Boundary's event logging system.
  ([PR](https://github.com/hashicorp/boundary/pull/5139))

* Update Storage Bucket type icon in Target view.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2503))

* Allow user to retry with authentication is pending with OIDC.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2512))

### Deprecations/Changes

* Remove deprecated `controllers` field from the worker config, which was deprecated in 0.9.0 for
`initial_upstreams`([PR](https://github.com/hashicorp/boundary/pull/5125))

## 0.17.2 (2024/09/25)

### New and Improved

* Improve performance of grants query by reducing the number of rows that need
  to be returned. ([PR](https://github.com/hashicorp/boundary/pull/5126))
* Add several indexes to database tables to improve performance of cascading
  deletes/updates to session tables.
  ([PR](https://github.com/hashicorp/boundary/pull/5126))
* Reorder indexes on several join tables to improve performance of grants query.
  ([PR](https://github.com/hashicorp/boundary/pull/5126))
* Make client cache sqlite database persistent between restarts of the client
  cache daemon. ([PR](https://github.com/hashicorp/boundary/pull/5126))
* Improve client cache performance by adding indexes, limiting results,
  and insuring only one refresh is running at a time for a given user and
  resource. ([PR](https://github.com/hashicorp/boundary/pull/5126))
* Add pagination support to client API and use pagination when caching
  resources in client cache.
  ([PR](https://github.com/hashicorp/boundary/pull/5101) and
  ([PR](https://github.com/hashicorp/boundary/pull/5107)

### Bug Fixes

* The Go API properly uses the passed in value for `WithRecursive` and
  `WithSkipCurlOutput` instead of always setting to true regardless of the
  passed-in value. ([PR](https://github.com/hashicorp/boundary/pull/5066))

## 0.17.1 (2024/08/21)

### New and Improved

* Add `GetDownstreamWorkersTimeout` config option which represents the period of
  time (as a duration) timeout for GetDownstreamWorkers call in
  DownstreamWorkerTicker. This is currently not documented and considered
  internal. ([PR](https://github.com/hashicorp/boundary/pull/5007))

### Bug Fixes

* Fixed issue where storage policies were not deleted when scopes are deleted
  ([PR](https://github.com/hashicorp/boundary/pull/5014))
* Contains Bug Fixes from 0.16.3

### Security

* Contains Security Fixes from 0.16.3

## 0.16.3 (2024/08/21)

### New and Improved

* Add `GetDownstreamWorkersTimeout` config option which represents the period of
  time (as a duration) timeout for GetDownstreamWorkers call in
  DownstreamWorkerTicker. This is currently not documented and considered
  internal. ([PR](https://github.com/hashicorp/boundary/pull/5007))

### Bug Fixes

* Minio large file support: Disable multipart uploads via minio to fix an issue
  where the file checksum is set incorrectly on each part of the upload, causing
  it to fail. This change fixes file uploads larger than 16MB and limits upload
  sizes to 5GB. ([PR](https://github.com/hashicorp/boundary/pull/5013)) and
  ([PR](https://github.com/hashicorp/boundary-plugin-minio/pull/21))
* Resolved an issue where session authorization was returning a `401` if the
  alias is non-existent or the alias does not resolve to anything. A `404`
  status code is now returned.
  ([PR](https://github.com/hashicorp/boundary/pull/5006)))

### Security

* curl (enterprise): The curl binary is no longer included in the published
  Docker container images for Boundary Enterprise to address the CVE-2024-7264
  vulnerability.
  [CVE-2024-7264](https://github.com/advisories/GHSA-97c4-2w4v-c7r8)

## 0.17.0 (2024/07/17)

### New and Improved

* SBC (Storage Bucket Credential): This release introduces, SBC, a resource that
represents credentials for authentication and authorization with an external
object store. There are two SBC types, managed secret and environmental.
([PR](https://github.com/hashicorp/boundary/pull/4933)),
([PR](https://github.com/hashicorp/boundary-plugin-minio/pull/18)) and
([PR](https://github.com/hashicorp/boundary-plugin-aws/pull/46))
  * SBC State: This release introduces, SBC State, which represents the ability
  for a worker to perform a specific action using the storage bucket. SBC
  permission types (write, read, & delete) represent an action that is required
  for the storage bucket to do as a routine task on an external object store.
  Each permission type has a permission state (ok, error, unknown).
  * SBC Worker Filtering: For protocol aware workers that require interaction
  with an external storage service, the workers will be filtered by the SBC
  state depending on the action and permission required.
* ui: Add multiple grant scope support for roles
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2388))
* ui: Add API tags support for workers and improve worker filtering for targets
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2393))
* Updated grpc to 1.61.1([PR](https://github.com/hashicorp/boundary/pull/4983))

### Bug Fixes

## 0.16.2 (2024/06/10)

### New and Improved

* Updated Minio plugin to allow for potential use with other S3-compatible
storage providers.
([PR](https://github.com/hashicorp/boundary-plugin-minio/pull/16)) and
([PR](https://github.com/hashicorp/boundary-plugin-minio/pull/17))

### Bug Fixes

* Fixed a bug where a worker credential rotation request suceeded on the
controller but the response to the worker was lost. This resulted in the
controller using a separate set of credentials than the worker, causing the
worker to be unable to connect to the controller. The fix implements the new
nodeenrollment library NodeIdLoader interface, which ensures that on store, if
worker NodeInformation has a previous key set, the worker will check and correct
its stored credential set to match. LodeNodeInformation was also updated to fix
a bug where in this split credential scenario, the current credential key was
assumed to be the incoming worker key, which caused the wrong key information to
be populated for the key id.
([PR](https://github.com/hashicorp/boundary/pull/4870))

### New and Improved

* Allow descriptions to contain newlines and other whitespace
  ([PR](https://github.com/hashicorp/boundary/pull/2599))
* Listed roles contain grant scope ID information
  ([PR](https://github.com/hashicorp/boundary/pull/4893))

### Deprecations/Changes

* The `grant_scope_id` field on roles, which was deprecated in 0.15.0, has been removed.
  ([PR](https://github.com/hashicorp/boundary/pull/4886))

## 0.16.1 (2024/05/30)

### New and Improved

* The observation tag was added to session recording and storage bucket proto messages for telemetry purposes. If you enable telemetry and observation events, Boundary will now collect data about session recording and storage buckets.
([PR](https://github.com/hashicorp/boundary/pull/4824)) and ([PR](https://github.com/hashicorp/boundary/pull/4825))

### Deprecations/Changes

* The `boundary daemon` command has been deprecated in favor of the new
  `boundary cache` command. The behavior remains the same. The `boundary search`
  command is unchanged.
  ([PR](https://github.com/hashicorp/boundary/pull/4808))
* The include_terminated field in the list sessions request will be removed
  in an upcoming release. After the deprecation process is complete and the
  field is removed terminated sessions will be returned
  in all list session responses unless filtered out using the filter field.
  ([PR](https://github.com/hashicorp/boundary/pull/4602))

### Bug Fixes

* Fix a dead lock issue where the controller could get stuck with all of its
  available database connections being stuck in `idle in transaction`.
  If a controller is configured to have a `max_open_connections`, and was under
  sufficient load in the form of requests from workers interacting with
  sessions, like in the form of authorizing new session connections, the
  controller could get stuck after consuming all of the database connections,
  leaving them in the `idle in transaction` state. This was due to a
  combination of issues, including the lack of a request timeout for worker to
  controller grpc requests, and the session repository attempting to use a
  separate database connection to retrieve a kms.Wrapper after already starting
  a database transaction. The fixes move these kms operations outside of the
  transaction and set a max request duration for the grpc requests based on
  the cluster's listener configuration.
  ([PR](https://github.com/hashicorp/boundary/pull/4803) and
  [PR](https://github.com/hashicorp/boundary/pull/4805))
* LDAP account attribute maps. Account attribute maps have been supported since
  the introduction of LDAP authentication, however a bug was present where we
  wouldn't take those into account upon authenticating (when receiving the
  information from the LDAP server). This is now resolved
  ([PR]((https://github.com/hashicorp/boundary/pull/4788))).

## 0.16.0 (2024/04/30)

### New and Improved

* Target aliases have been added: You can now create an alias for a target. In
  most situations where you would use a target id, you can now instead use the
  alias value. Create an alias with `boundary aliases create target -value
  example.boundary -destination-id ttcp_1234567890` and connect to a target
  using an alias using `boundary connect example.boundary`
* Worker local storage state: Self managed workers that are configured to be
  used for session recordings will report the state of the its disk space. To
  learn more about this new feature, refer to the
  [documentation](http://developer.hashicorp.com/boundary/docs/configuration/session-recording/create-storage-bucket#local-storage).
* MinIO storage plugin: You can now create a storage bucket that allows Boundary
  to interoperate with a MinIO cluster for Session Recording storage. This
  includes some added functionality such as credential rotation and credential
  management. To learn more about the plugin, refer to the
  [readme](https://github.com/hashicorp/boundary-plugin-minio?tab=readme-ov-file#minio-plugin-for-hashicorp-boundary).
  *Note:* Due to a library incompatibility, this release is not yet compatible
  with the `netbsd` operating system. Please refer to the following
  [documentation](http://developer.hashicorp.com/boundary/docs/configuration/session-recording/create-storage-bucket)
  to learn how to create a storage bucket.
* ui: Add UI support for filtering and pagination
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2237))
* ui: Add UI support for MinIO (Enterprise and HCP Boundary only)
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2248))

### Added dependency

* postgres `citext` dependency added to enable aliases to be globally unique in
  a case insensitive way.

## 0.15.4 (2024/04/09)

### Security

* Go version bumped to 1.22.2 to address
  [CVE-2023-45288](https://github.com/advisories/GHSA-4v7x-pqxf-cx7m)

## 0.15.3 (2024/03/21)

### Bug Fixes

* Fix a nil pointer error in the client cache daemon when a refresh was forced
  performing a boundary search.
  ([PR](https://github.com/hashicorp/boundary/pull/4503))
* workers: Workers connecting over high latency connections, or to controllers
  with high latency between the controller and the database, could time out and
  throw errors that may not have been recoverable if it was during initial
  registration ([PR](https://github.com/hashicorp/boundary/pull/4535))
* Resolved an issue introduced in 0.14 where, after successfully deleting an AWS S3
  Storage Bucket with credential rotation enabled, Boundary could not delete the
  associated IAM Access Key resource

### New and Improved

* templating: A new templating function `coalesce` can be used to match a
  template against multiple possible values, returning the first non-empty
  value. As an example, this can be used in a credential library to allow a
  username value that might be comprised of a name or login name depending on
  the auth method, e.g. `{{ coalesce .Account.Name .Account.LoginName}}`
  ([PR](https://github.com/hashicorp/boundary/pull/4492)))

## 0.15.2 (2024/03/11)

### Bug Fixes

* Go version bump 1.21.8 to address (CVE-2024-24783, CVE-2023-45290,
  CVE-2023-45289, CVE-2024-24785, CVE-2024-24784)

* Protobuf Go update to address [CVE-2024-24786](https://github.com/advisories/GHSA-8r3f-844c-mc37)

## 0.15.1 (2024/02/28)

### Bug Fixes

* cli: Update proxy listener to not close when the number of connections left
  for the session is zero. The listener will refuse new connections when the
  number of connections left is zero but existing connections will be active.
  This fixes a CLI client issue where sessions with max connection count
  configured were closed when the number of connections left hit 0.
  ([Issue](https://github.com/hashicorp/boundary/issues/4364),
  ([PR](https://github.com/hashicorp/boundary/pull/4389)))
* Fix issue where the websocket connection was throwing closing errors during
  the session teardown.
  ([PR](https://github.com/hashicorp/boundary/pull/4389))

### New and Improved

* feat: support added for tracking and reporting monthly active users for
  the purpose of billing. It adds a new API endpoint,
  `/v1/billing:monthly-active-users` and new cli command,
  `boundary billing monthly-active-users` that can be used to view the monthly
  active user counts.

## 0.15.0 (2024/01/30)

### Deprecations/Changes

* Per the note in Boundary 0.13.0, the previous `kms` worker method has been
  removed. Since 0.13.0, unless the `use_deprecated_kms_auth_method` value was
  set on the worker config, the new `kms` mechanism was already being used; this
  is simply no longer an available option.
* Per the notes in Boundary 0.12.0 and 0.14.0, it is now an error if an address
  on a host or target contains a port. As of this release, this restriction also
  affects existing addresses (not just creation/updating via the API) so any
  existing addresses containing a port will not be able to be used as part of a
  target's session authorization call.
* The `grant_scope_id` field on roles is now deprecated in favor of the multiple
  grant scope support.
* Per the note in Boundary 0.13.1, the `id` field in grants has changed to `ids`
  which allows multiple ids to be included; existing grants submitted to
  Boundary will continue to work, but grants using "id" can no longer be added
  to or set on a role.
* All list endpoints except workers now return the first 1000 items instead
  of all items if no parameters are provided. The number of items returned can
  be configured through the new controller configuration value `max_page_size`.
  The Admin UI, CLI and api package automatically paginate results.

### New and Improved

* Multiple grant scopes in roles: Roles now support multiple grant scopes, along
  with the special values `this`, `children` (global/org only) to apply to all
  direct children of a scope, and `descendants` (global only) to apply to all
  descendants of a scope. These use the new actions `add-grant-scopes`,
  `set-grant-scopes`, and `remove-grant-scopes` on roles. For now the
  `grant_scope_id` field on roles will continue to be able to be set, which will
  set a single grant scope, but this capability is now deprecated.
* Policies (Enterprise and HCP Boundary only): This release introduces Policies, a
  Boundary resource that represents a Governance Policy to enforce. The first
  implementation targets Storage Policies, which enables administrators to automate
  the process of retention and deletion of Session Recordings, ensuring that they're only
  retaining data that is explicitly required from a security/compliance perspective.
  * ui: Add full UI support for Storage Policies managing the lifecycle of Session Recordings.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/2089))
* New generic commands `read`, `update`, and `delete` have been added. These
  allow operating on resources by directly specifying the ID of the resource as
  the next parameter (e.g. `boundary update ttcp_1234567890`). Subtypes do not
  need to be specified (e.g. that command is equivalent to `boundary targets
  update tcp -id ttcp_1234567890`), and any flags given after the ID are passed
  through to the type-specific subcommand. Once the ID has been entered,
  autocomplete is also supported.
  ([PR](https://github.com/hashicorp/boundary/pull/3992))
* The `key_id` parameter within SSH Certificate Credential Libraries now accepts
  the use of templated parameters
  ([PR](https://github.com/hashicorp/boundary/pull/4215))
* List endpoint pagination: All list endpoints except workers now support pagination.
  * api: All list endpoints except workers have added support for pagination.
    The api package automatically paginates until the end of the results. The new
    `WithListToken`` option can be used to request a list of updated and deleted resources
    relative to the last result received.
  * config: add new controller field `max_page_size` for controlling the default and max size
    of pages when paginating through results.
* New command `search` has been added allowing quick searching of targets or
  sessions. It utilizes a client side cache also added in this release. The
  client side cache starts itself automatically in the background when successfully
  executing any command that communicates with a Boundary controller. To disable
  the client cache from starting automatically set the
  `BOUNDARY_SKIP_CACHE_DAEMON` environment variable or pass the
  `-skip-cache-daemon` flag when running a command that may start it.
  Commands `daemon start`, `daemon stop`, `daemon status`, and `daemon add-token`
  were added to help manage the cache. The cache does not currently work with
  Boundary instances that require the use of client side certs.

## 0.14.3 (2023/12/12)

### New and Improved

* Added the ability to enforce rate limits on the Controller API. This version
  enables rate limits by default. For details on the default rate limits,
  how to configure rate limits, and how to disable rate limiting see the
  noted PR. ([PR](https://github.com/hashicorp/boundary/pull/4092))
* Add support for OIDC prompts. Using prompts, the Relying Party (RP) can
  customize the authentication and authorization flow to suit their specific
  needs and improve the user experience. [OIDC Authentication request]
  (https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) server.
  ([PR](https://github.com/hashicorp/boundary/pull/4053))

### Bug Fixes

* Update go-kms-wrapping/extras/kms dependency to allow external wrappers
  without a key id to be used within a KMS config stanza.  Note: this fix allows
  GCP KMS keys to be again with Boundary, which had stopped working in v0.13.0.
  ([PR](https://github.com/hashicorp/boundary/pull/4058))

* Two Vault client settings were not being properly used when constructing a
  Vault client. ([PR](https://github.com/hashicorp/boundary/pull/3973))

  The `TLS Skip Verify` setting was only being set if a `CA Cert` was also
  configured. This fix sets the `TLS Skip Verify` when configured regardless of
  other settings.

  The `TLS Server Name` setting was never being set. Bad programmers. This fix
  now sets it on the Vault client if the Vault Credential Store has been
  configured to use a value for this setting.

### Security

* deps: Bump Go version to v1.21.5. This is to address multiple security
  vulnerabilities. Most notable for boundary is a fix in net/http to limit
  chunked data overhead. See https://groups.google.com/g/golang-announce/c/iLGK3x6yuN

## 0.14.2 (2023/11/2)

### New and Improved

* Expose Valid Principals for Vault SSH Signed Certs: Allow users to add
  additional valid principals when creating a vault ssh signed cert credential
  library ([PR](https://github.com/hashicorp/boundary/pull/3791)).

### Bug Fixes

* High CPU consumption: A background GRPC connection state check caused high CPU
  utilization. This was caused by a long running loop that was checking for GRPC
  connection state changes between a worker and an upstream connection address.
  The loop was not correctly waiting for GRPC connection state changes before
  running. The issue was fixed by correctly updating the state that determines
  when the loop in GRPC connection state check should run.
  ([PR](https://github.com/hashicorp/boundary/pull/3884))
* LDAP auth methods: Fix encoding of mTLS client key which prevented Boundary
  from making mTLS connections to an LDAP server
  ([Issue](https://github.com/hashicorp/boundary/issues/3927),
  [PR](https://github.com/hashicorp/boundary/pull/3929)).

## 0.14.1 (2023/10/17)

### Security

* deps: Bump Go version to v1.21.3; gRPC to v1.58.3; golang.org/x/net to
  v0.17.0. This is to address a security vulnerability in the HTTP stack where a
  malicious HTTP/2 client which rapidly creates requests and immediately resets
  them can cause excessive server resource consumption.

## 0.14.0 (2023/10/10)

### Deprecations/Changes

* Per the note in Boundary 0.12.0, the `vault` credential library subtype has
  now been removed in favor of `vault-generic`. For example, instead of
  `boundary credential-libraries create vault`, you must use `boundary
  credential-libraries create vault-generic`.
* Per the note in Boundary 0.12.0, errors returned from the cli when using the
  `-format=json` option will now only use the `status_code` field. The `status`
  field has been removed.
* Per the note in Boundary 0.12.0, targets require a default port value. Ports
  defined as part of a host address were ignored but allowed as part of a target
  definition; from 0.14.0 onwards, any port defined on a host address will now
  become an error.
* Targets: Per the note in Boundary 0.10.10, target Application Credentials has
  been renamed to Brokered Credentials. `application-credential-source` has been
  removed as a field. `brokered-credential-source` should be used instead.
  ([PR](https://github.com/hashicorp/boundary/pull/3728), [deprecated
  changelog](#0100-20220810)).

### New and Improved

* cli: Add support for specifying a command that will be executed on the remote host when
  using the `boundary connect ssh` subcommand.
  ([Issue](https://github.com/hashicorp/boundary/issues/3631),
  [PR](https://github.com/hashicorp/boundary/pull/3633)).
* feat: add API support for additional LDAP auth method fields:
  `maximum_page_size` and `dereference_aliases`
  ([PR](https://github.com/hashicorp/boundary/pull/3679)).
* feat: add worker upstream connection status to ops health check
  ([PR](https://github.com/hashicorp/boundary/pull/3650)).
* feat: allow HCP cluster id to be sourced from file or env variable
    ([PR](https://github.com/hashicorp/boundary/pull/3709)).
* feat: add support for telemetry events via flag or Boundary configuration
  (requires observation events to be enabled). Deny filter now filters
  coordination worker status from observation events by default. (This behavior
  is overridden by any user specified allow or deny filters)
  ([PR](https://github.com/hashicorp/boundary/pull/3753)).
* ui: Add full UI support for LDAP auth method
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1782))
* ui: Add new attribute fields to storage bucket to support the assume role service in AWS.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1901))

### Bug Fixes

* LDAP auth methods: allow bind-dn and bind-password to be updated
  independently. ([PR](https://github.com/hashicorp/boundary/pull/3511))
* targets: Fix address field not being populated if the number of targets on a
  list returns more than 10000 entries
  ([PR](https://github.com/hashicorp/boundary/pull/3644))
* cli: Fix issue when using the `authenticate` command against a password auth
  method on Windows where the password would be swallowed when the login name is
  submitted ([PR](https://github.com/hashicorp/boundary/pull/3800))
* worker: Fix an issue that could cause intermittent startup issues on slow
  systems ([PR](https://github.com/hashicorp/boundary/pull/3803))
* cli: Remove websocket max message size. This fixes issues where large message
  sizes are sent to the client from a worker which resulted in the connection
  being terminated, as is the case with an scp download when using an SSH
  Target. ([PR](https://github.com/hashicorp/boundary/pull/3808))

## 0.13.5 (2023/12/12) (Enterprise and HCP Boundary only)

### Security

* deps: Bump Go version to v1.21.5. This is to address multiple security
  vulnerabilities. Most notable for boundary is a fix in net/http to limit
  chunked data overhead. See https://groups.google.com/g/golang-announce/c/iLGK3x6yuN

## 0.13.1 (2023/07/10)

### New and Improved

* roles: In grants, the `id` field has been changed to `ids` (but `id` will
  still be accepted for now, up until 0.15.0). In the `ids` field, multiple IDs
  can now be specified in a grant, either via commas (text format) or array
  (JSON format). ([PR](https://github.com/hashicorp/boundary/pull/3263)).
* dev environment: When running `boundary dev` the initial LDAP auth-method with an
  ID of `amldap_1234567890` is now in a public-active state, so it will be returned
  in the response from `boundary auth-methods list`

### Deprecations/Changes

* Grants can now accept more than one ID per grant string (or entry in JSON) via
  the `ids` parameter. In 0.15.0 the ability to add new grants via the `id`
  parameter will be removed.

### Bug Fixes

* PKI worker authentication: A worker authentication record can be stored more than once, if it matches the
  existing record for that worker auth key ID. Fixes an edge case where a worker attempted authorization
  and the controller successfully stored the worker auth record but went down before returning authorization
  details to the worker. ([PR](https://github.com/hashicorp/boundary/pull/3389))
* LDAP managed groups: adding/setting/removing a principal to a role now works
  properly when it's an LDAP managed group.
  ([PR](https://github.com/hashicorp/boundary/pull/3361) and
  [PR](https://github.com/hashicorp/boundary/pull/3363))

## 0.13.0 (2023/06/13)

### New and Improved

* SSH Session Recordings (Enterprise and HCP Boundary only): SSH targets can now
  be configured to record sessions. Recordings are signed and stored in a
  Storage Bucket. Recordings can be played back in the admin UI.
  * Storage Buckets: This release introduces Storage Buckets, a Boundary
    resource that represents a bucket in an external object store. Storage
    Buckets can be defined at the global or org scope. When associated with an
    SSH target, the storage bucket is used to store session recordings. This
    release includes support for AWS S3 only.
  * BSR (Boundary Session Recording) file format: BSR is a new specification
    that defines a hierarchical directory structure of files and a binary file
    format. The contents of a BSR include all data transmitted between a user
    and a target during a single session, relevant session metadata and summary
    information. The BSR also includes checksum and signature files for
    cryptographically verifying BSR contents, and a set of KMS wrapped keys for
    use in BSR verification. The BSR format is intended to be extensible to
    support various protocols. With this release BSR supports the SSH protocol.
    It also supports converting an SSH channel recording into an
    [asciicast](https://github.com/asciinema/asciinema/blob/develop/doc/asciicast-v2.md)
    format that is playable by asciinema.
  * To learn more about this new feature, refer to the
    [documentation](http://developer.hashicorp.com/boundary/docs/configuration/session-recording).
* KMS workers: KMS workers now have feature parity with PKI workers (they
  support multi-hop and Vault private access) and support separate KMSes for
  authenticating downstreams across different networks. See the [worker
  configuration
  documentation](https://developer.hashicorp.com/boundary/docs/configuration/worker)
  for more information. ([PR](https://github.com/hashicorp/boundary/pull/3101))
* roles: Perform additional validity checking on grants at submission time
  ([PR](https://github.com/hashicorp/boundary/pull/3081))
* targets: The new `default_client_port` field allows specifying the default
  port to use on the client side when connecting to a target, unless overridden
  by the client via `-listen-port`
  ([PR](https://github.com/hashicorp/boundary/pull/2767))
* cli/api/sdk: New LDAP auth method type added with support for create, read,
  update, delete, and list (see new cli `ldap` subcommands available on CRUDL
  operations for examples), as well as the ability to authenticate against it
  via the SDK, CLI, admin UI, and desktop client.
  ([PR](https://github.com/hashicorp/boundary/pull/2912))
* ui: Display external names when listing dynamic hosts ([PR](https://github.com/hashicorp/boundary-ui/pull/1664))
* ui: Add support for LDAP authentication ([PR](https://github.com/hashicorp/boundary-ui/pull/1645))
* Dynamic Host Catalog: You can now view the AWS or Azure host name when listing hosts in CLI,
  admin console, and desktop client. ([PR](https://github.com/hashicorp/boundary/pull/3074))
* Add configuration for license reporting (Enterprise only)

### Deprecations/Changes

* With the introduction of the new KMS variant for worker registration (as
  described below), using the deprecated behavior requires opting-in. This is
  only recommended if compatibility with pre-0.13 workers using the KMS auth
  method is required. Requiring opting in removes some potentially confusing
  behavior for deciding when to use the old versus new mechanism. To opt in, add
  `use_deprecated_kms_auth_method = true` to the `worker` config block. Note
  that if a 0.13+ worker using KMS connects to a 0.13+ controller using KMS, the
  transition to the new method will happen automatically. To go back to the old
  method after that will require the worker to be deleted and re-added with the
  `use_deprecated_kms_auth_method` config field specified.
* When grants are added to roles additional validity checking is now performed.
  This extra validity checking is designed to reject grants that are not
  [documented grant
  formats](https://developer.hashicorp.com/boundary/docs/concepts/security/permissions/permission-grant-formats)
  or are for combinations of IDs and types that cannot actually be used
  together. These previously would have been accepted without error but would
  never result in permissions being granted, causing confusion. As a result,
  attempting to write such grants into roles may now result in an error; the
  error message gives hints for resolution.
* `WithAutomaticVersioning` for auth tokens in Go SDK: this option was
  incorrectly being generated for auth token resources, which do not support
  versioning. This is technically a breaking change, but it was a no-op option
  anyways that there was no reason to be using. It has now been removed.
* Plugins: With the introduction of the storage plugin service, the Azure and AWS Host plugin
  repositories have been renamed to drop the `host` element of the repository name:

   - https://github.com/hashicorp/boundary-plugin-host-aws -> https://github.com/hashicorp/boundary-plugin-aws
   - https://github.com/hashicorp/boundary-plugin-host-azure -> https://github.com/hashicorp/boundary-plugin-azure

  Similarly the `plugins/host` package has been renamed to `plugins/boundary`
  ([PR1](https://github.com/hashicorp/boundary/pull/3262),
  [PR2](https://github.com/hashicorp/boundary-plugin-aws/pull/24),
  [PR3](https://github.com/hashicorp/boundary-plugin-azure/pull/12),
  [PR4](https://github.com/hashicorp/boundary/pull/3266)).
* PostgreSQL 12 or greater is now required. PostgreSQL 11 is no longer
  supported.

### Bug Fixes

* targets: `authorize-session` now works properly when using a target's name as
  the identifier and the target name contains one or more slashes
  ([PR](https://github.com/hashicorp/boundary/pull/3249))
* resource listing: API requests to list a resource (targets, sessions, users,
  etc) now properly return all resources the callers has appropriate permission
  to list ([PR](https://github.com/hashicorp/boundary/pull/3278))
* sessions: Fix a bug that contributed to slow response times when listing
  sessions that had a large number of connections
  ([PR](https://github.com/hashicorp/boundary/pull/3280))
* ui: Fix `client secret` bug for OIDC authentication methods([PR](https://github.com/hashicorp/boundary-ui/pull/1698))
* ui: Fix linking to a Host from the Host Set screen of a Dynamic Host Catalog ([PR](https://github.com/hashicorp/boundary-ui/pull/1659))

## 0.12.3 (2023/05/26)

Note: As this issue currently only affected HCP Boundary customers, there is no
open-source release of 0.12.3; the same fixes will be in 0.13.0 OSS.

### Bug Fixes

* workers: A bug in PKI worker auth rotation could mean that after a rotation
  the controller (or upstream worker) and downstream worker side could pick
  different certificate chains for authentication, with the only remedy being to
  re-authorize the workers. This has been fixed. If this bug was previously hit,
  in some specific cases updating only the worker to 0.12.3 will fix it;
  otherwise reauthorization will be necessary.

## 0.12.2 (2023/04/04)

### Security

* Boundary now uses Go 1.19.8 to address CVE-2023-24536. See the
  [Go announcement](https://groups.google.com/g/golang-announce/c/Xdv6JL9ENs8) for
  more details.

## 0.12.1 (2023/03/13)

### Bug Fixes

* cli: Fix fallback parsing of un-typed credentials for `boundary connect`.
  When using a vault credential library with no credential type set, boundary
  will perform a best effort attempt to parse any brokered credentials. If the
  credentials are successfully parsed, they can be used by the subprocess
  spawned when using the connect subcommands, i.e. `ssh` or `psql`. With the
  change to the vault credential library subtype, this fallback parsing would
  fail. Note that if the credential library has a credential type, by using
  `-credential-type` when creating the credential library, the credential was
  correctly parsed. This fallback parsing is now fixed, but in order to support
  older clients, credential libraries will need to be recreated with a
  credential type. [PR](https://github.com/hashicorp/boundary/pull/2989)
* ui: Fix credential library not saving correctly when trying to save it as a
  generic secrets type. ([PR](https://github.com/hashicorp/boundary-ui/pull/1640))
* sessions: Fix tofu token retrieval. ([PR](https://github.com/hashicorp/boundary/pull/3064))

## 0.12.0 (2023/01/24)

### Deprecations/Changes

* In Boundary 0.9.0, targets were updated to require a default port value. This
  had been the original intention; it was a mistake that it was optional.
  Unfortunately, due to a separate defect in the update verification logic for
  static hosts, it was possible for a host to be updated (but not created) with
  a port. This meant that targets could use ports attached to host addresses,
  which was not the intention and leads to confusing behavior across different
  installations. In this version, updating static hosts will no longer allow
  ports to be part of the address; when authorizing a session, any port on such
  a host will be ignored in favor of the default port on the target. In Boundary
  0.14.0, this will become an error instead. As a consequence, it means that the
  fallback logic for targets that did not have a default port defined is no
  longer in service; all targets must now have a default port defined.
* With the introduction of `vault-ssh-certificate` credential libraries, the
  `vault` credential library subtype is being renamed to `vault-generic` to
  denote it as a credential library that can be used in a generalized way to
  issue credentials from vault. Existing credential libraries with the
  subtype of `vault` will be updated to `vault-generic`. The subtype of
  `vault` will still be accepted as a valid subtype in API requests to the
  credential libraries endpoints, but is deprecated. Instead `vault-generic`
  should be used. In addition the `boundary credential-libraries create
  vault` and `boundary credential-libraries update vault` subcommands will
  still function, but are deprecated. Instead `boundary credential-libraries
  create vault-generic` and `boundary credential-libraries update
  vault-generic` should be used. Also note that any credential library created
  using the subtype of `vault`, either via the API or via the deprecated
  subcommand, will have the subtype set to `vault-generic`. The deprecated
  subtype and subcommands will be removed in boundary 0.14.0, at which point
  `vault-generic` must be used.
* In Boundary 0.1.8 using the `-format=json` option with the cli would provide
  a `status_code` for successful API requests from the cli. However, in the
  case where an error was returned, the JSON would use `status` instead. This
  inconsistency has been fixed, with `status_code` being used in both cases.
  For error cases `status` will still be populated, but is deprecated and will
  be removed in 0.14.0.

### New and Improved

* Direct Address Targets: You can now set an address directly on a target,
  bypassing the need for host catalogs, host sets and hosts.
  ([PR](https://github.com/hashicorp/boundary/pull/2613))
* Custom Response Headers: Adds ability to set api and ui response headers based
  on status code. Includes default secure CSP and other headers.
  ([PR](https://github.com/hashicorp/boundary/pull/2587))
* metrics: Adds accepted connections and closed connections counters to keep track
  downstream connections for worker and controller servers.
  ([PR](https://github.com/hashicorp/boundary/pull/2668))
* Egress and Ingress worker filters: The target `worker_filter` field has been deprecated and
 replaced with egress and ingress worker filters. Egress worker filters determine which workers are
 used to access targets. Ingress worker filters (HCP Boundary only) determine which workers are
 used to connect with a client to initiate a session. ([PR](https://github.com/hashicorp/boundary/pull/2654))
* Multi-Hop Sessions (HCP Boundary only): Multi-hop PKI workers can communicate with each other to serve
 2 primary purposes: authentication and session proxying. This results in the ability to chain
 multiple workers together to access services hidden under layers of network security. Multi-hop
 workers can also establish a TCP session through multiple workers, with the ability to reverse
 proxy and establish a connection.
* Vault SSH certificate credential library: A new credential library that uses
  the vault ssh secret engine to generate ssh private key and certificates. The
  library can be used as an injected application credential source for targets
  that support credential injection. ([PR](https://github.com/hashicorp/boundary/pull/2860))
* ui: Add support for managed groups in add-principals list.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1548))

### Bug Fixes

* plugins: Ignore `SIGHUP` sent to parent process; some init systems, notably
  `dumb-init`, would pass them along to the child processes and cause the
  plugin to exit ([PR](https://github.com/hashicorp/boundary/pull/2677))
* data warehouse: Fix bug that caused credential dimensions to not get
    associated with session facts ([PR](https://github.com/hashicorp/boundary/pull/2787)).
* sessions: Fix two authorizeSession race conditions in handleProxy. ([PR](https://github.com/hashicorp/boundary/pull/2795))
* cli: When using `-format=json` the JSON was inconsistent in how it reported
  status codes. In successful cases it would use `status_code`, but in error
  cases it would use `status`. Now `status_code` is used in both cases. In
  error cases `status` is still populated, see the deprecations above for
  more details. ([PR](https://github.com/hashicorp/boundary/pull/2887))
* database: Add job that automatically cleans up completed runs in the `job_run` table.
  ([PR](https://github.com/hashicorp/boundary/pull/2866))
* core: Linux packages now have vendor label and set the default label to HashiCorp.
  This fix is implemented for any future releases, but will not be updated for historical releases.

## 0.11.2 (2022/12/09)

### Security

* Boundary now uses Go 1.19.4 to address security vulnerability (CVE-2022-41717) See the
  [Go announcement](https://groups.google.com/g/golang-announce/c/L_3rmdT0BMU) for
  more details.

## 0.11.1 (2022/11/30)

### New and Improved

* Vault Parameter Templating: In `vault` credential libraries, the paths and any
  POST bodies can contain templated parameters using Go template syntax (similar
  to Consul-Template). The following template parameters are supported (note
  that account values are tied to the account associated with the token making
  the call):
    * `{{ .User.Id }}`: the user's ID
    * `{{ .User.Name }}`: the user's name (from the user resource)
    * `{{ .User.FullName }}`: the user's name (from the account corresponding to
    the primary auth method in the user's scope; this may not be populated or
    maybe different than the account name in the template)
    * `{{ .User.Email }}`: the user's email address (same caveat as `FullName`)
    * `{{ .Account.Id }}`: the account's ID
    * `{{ .Account.Name }}`: the account's name (from the account resource)
    * `{{ .Account.LoginName }}`: the account's login name (if used by that type
    of account)
    * `{{ .Account.Subject }}`: the account's subject (if used by that type
    of account)
    * `{{ .Account.Email }}`: the account's email (if used by that type
    of account)

    Additionally, there is currently a single function that strips the rest of a
    string after a specified substring; this is useful for pulling an user/account name from an email address. In the following example it uses the account email can be any other parameter:

    * `{{ truncateFrom .Account.Email "@" }}`: this would turn `foo@example.com` into `foo`
* Per-scope key lifecycle management: You can now manage the lifecycles of both Key
  Encryption Keys (KEKs) and Data Encryption Keys (DEKs) using the new key rotation
  and key version destruction functionality. To learn more about this new feature,
  refer to the
  [documentation](https://developer.hashicorp.com/boundary/docs/secure/encryption/data-encryption).

  Upgrade notice: If the Database purpose DEK for a scope is destroyed, you must use
  the API to cancel any sessions that predate the upgrade.
  ([PR](https://github.com/hashicorp/boundary/pull/2477))
* session: The amount of bytes received and transmitted over a session
  is now recorded and persisted. ([PR](https://github.com/hashicorp/boundary/pull/2503))

### Bug Fixes

* accounts: Deleted auth accounts would still show up as being associated with a
  User when reading the User
  ([PR](https://github.com/hashicorp/boundary/pull/2528))
* sessions: Fix workers not being in random order when returned to clients at
  `authorize-session` time, which could allow one worker to bear the majority of
  sessions ([PR](https://github.com/hashicorp/boundary/pull/2544))
* workers: In some error conditions when sending status to controllers, errors
  could be written to stdout along with a message that they could not
  successfully be evented instead of being written to the event log
  ([PR](https://github.com/hashicorp/boundary/pull/2544))
* workers: Fixed a panic that can happen in certain situations
  ([PR](https://github.com/hashicorp/boundary/pull/2553))
* sessions: Fixed a panic in a controller when a worker is deleted while
  sessions are ongoing ([PR](https://github.com/hashicorp/boundary/pull/2612))
* sessions: Fixed a panic in a worker when a user with an active
  session is deleted ([PR](https://github.com/hashicorp/boundary/pull/2629))
* sessions: Fixed a bug where reading a session after its associated project
  had been deleted would result in an error
  ([PR](https://github.com/hashicorp/boundary/pull/2615))
* config: Fixed a bug where supplying multiple KMS blocks with the same purpose
  would silently ignore all but the last block
  ([PR](https://github.com/hashicorp/boundary/pull/2639))

### Deprecations/Changes

* In order to standardize on the templating format, [templates in
  grants](https://developer.hashicorp.com/boundary/docs/concepts/security/permissions/permission-grant-formats#templates)
  now are documented to use the new capitalization and format; however, the
  previous style will continue to work.

## 0.11.0 (2022/09/27)

### Known Issues

* PKI workers in past versions did not store a prior encryption key, and a bug
  prior to 0.11.0 meant that auth rotations could happen more frequently than
  expected. This could cause some race issues around rotation time. However,
  there was another issue where a past worker authentication record could be
  looked up for some operations instead of the current one, made more likely by
  the too-frequent rotations. In 0.11.0 we attempt to ensure that the record
  that remains on upgrade is the most current one, but it is possible that the
  wrong one is chosen, leading to a failure for the worker to authenticate or
  for some operations to consistently fail. In this case, the worker will need
  to be deleted and re-authorized. We apologize for any issues this causes and
  this should be remedied going forward.

### Bug Fixes

* scopes: Organizations could be prevented from being deleted if some resources
  remained ([PR](https://github.com/hashicorp/boundary/pull/2465))
* workers: Authentication rotation could occur prior to the expected time
  ([PR](https://github.com/hashicorp/boundary/pull/2484))
* workers: When looking up worker authentication records, an old record could be
  returned instead of the new one, leading to errors for encryption or
  decryption operations ([PR](https://github.com/hashicorp/boundary/pull/2495))

### New and Improved

* vault: (HCP Boundary only): Private Vault clusters can be used with HCP Boundary by using PKI workers
  deployed in the same network as a private cluster. Tags are used to control which PKI workers can manage private Vault
  requests by specifying a `worker_filter` attribute when configuring a Vault credential store.
* credentials: There is now a `json` credential type supported by `static`
  credential stores that allows submitting a generic JSON object to Boundary for
  use with credential brokering workflows
  ([PR](https://github.com/hashicorp/boundary/pull/2423))
* ui: Add support for worker management
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1229))
* ui: Add support for PKI worker registration
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1244))
* ui: Add support for Static Credential Stores
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1193))
* ui: Add support for Username & Password Credentials
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1205))
* ui: Add support for Username & Key Pair Credentials
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1266))
* ui (HCP Boundary only): SSH Target creation along with injected application
  credential support ([PR](https://github.com/hashicorp/boundary-ui/pull/1027))
* ui (HCP Boundary only): Update vault credential stores to support private
  vault access ([PR](https://github.com/hashicorp/boundary-ui/pull/1318))
* ui: Improve quick setup wizard onboarding guide resource names
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1328))
* ui: Updates to host catalog and host set forms and “Learn More” links
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1342))
* workers: Added the ability to read and reinitialize the Worker certificate
  authority ([PR1](https://github.com/hashicorp/boundary/pull/2312),
  [PR2](https://github.com/hashicorp/boundary/pull/2387))
* workers: Return the worker Boundary binary version on worker list and read
  ([PR](https://github.com/hashicorp/boundary/pull/2377))
* workers: Addition of worker graceful shutdown, triggered by an initial
  `SIGINT` or `SIGTERM` ([PR](https://github.com/hashicorp/boundary/pull/2455))
* workers: Retain one previous encryption/decryption key after authentication
  rotation ([PR](https://github.com/hashicorp/boundary/pull/2495))

### Deprecations/Changes

* In 0.5.0, the `add-host-sets`, `remove-host-sets`, and `set-host-sets` actions
  on targets were deprecated in favor of `add-host-sources`,
  `remove-host-sources`, and `set-host-sources`. Originally these actions and
  API calls were to be removed in 0.6, but this was delayed to give extra time
  for clients to switch over. This has now been fully switched over. A database
  migration will modify any grants in roles to have the new actions. This same
  changeover has been made for `add-/remove-/set-credential-libraries` to
  `add-/remove-/set-credential-sources`, although those actions would only be in
  grant strings in very rare circumstances as the `-sources` actions replaced
  the `-libraries` actions very quickly.
  ([PR](https://github.com/hashicorp/boundary/pull/2393))

## 0.10.5 (2022/09/13)

### Known Issues

* There is bug that prevents deleting an org in some circumstances. This can be
  worked around by first deleting all projects in the org, then deleting the
  org. This will be fixed in 0.11.0.

### Bug Fixes

* grants: Properly resolve "only self" for permissions. When generating
  permissions from grants, if a single grant was limited only to a set of "self"
  actions and that was the last grant parsed (which would be semi-random
  depending on a number of factors), the overall set of permissions would be
  marked as only-self. This would result in the generated permissions being more
  limiting then they should be based on the grants. This only impacts the
  sessions list endpoint. It would result in users that have been granted access
  to list other user's sessions to be unable to see these sessions in the list
  results ([PR](https://github.com/hashicorp/boundary/pull/2448)).

## 0.10.4 (2022/09/13)

### Known Issues

* There is bug that prevents deleting an org in some circumstances. This can be
  worked around by first deleting all projects in the org, then deleting the
  org. This will be fixed in 0.11.0.

### New and Improved

* Controller-led worker authorization: This is a second authorization option for
  the workers using PKI-based authentication that was introduced in Boundary
  0.10.0. In 0.10.0, the only mode available was "worker-led", in which a worker
  generates an authorization request which can be submitted to a controller to
  authorize the worker. With this new controller-led flow, a worker can be
  created via the controller API first and return a one-time-use authorization
  token. This token can then be made available to the worker at startup time via
  its configuration file, env var, or a file with the value. If the worker is
  not authorized and this token is provided, it will use the token to authorize
  itself to the controller and set up PKI-based authentication.
  ([PR](https://github.com/hashicorp/boundary/pull/2413))
* Initial upstreams reloading on `SIGHUP`: Workers will now re-read the
  `initial_upstreams` value from the configuration file when given a SIGHUP.
  This allows a worker to reconnect to controllers if the full set of
  controllers has been changed over at the same time, without having to restart
  the worker. ([PR](https://github.com/hashicorp/boundary/pull/2417))
* Database URL reloading on `SIGHUP`: Controllers will now re-read the database
    url value from the configuration file when given a SIGHUP. This is
    particularly useful for allowing database credentials to rotate and
    signaling the controller to use the new credentials without the need for a
    restart. ([PR](https://github.com/hashicorp/boundary/pull/2422))
* Additional improvements to response time for listing sessions and targets
    ([PR](https://github.com/hashicorp/boundary/pull/2342)).

### Bug Fixes

* aws host catalog: Fix an issue where the request to list hosts could timeout
  on a large number of hosts
  ([Issue](https://github.com/hashicorp/boundary/issues/2224),
  [PR](https://github.com/hashicorp/boundary-plugin-host-aws/pull/17))
* aws host catalog: Fix an issue where filters could become unreadable in the UI
  if only one filter was created and was set by the CLI or directly via the API
  ([PR1](https://github.com/hashicorp/boundary/pull/2376),
  [PR2](https://github.com/hashicorp/boundary-plugin-host-aws/pull/16))
* aws host catalog: Use provided region for IAM calls in addition to EC2
  ([Issue](https://github.com/hashicorp/boundary/issues/2233),
  [PR](https://github.com/hashicorp/boundary-plugin-host-aws/pull/18))
* azure host catalog: Fix hosts not being found depending on the exact filter
  used because different filters return values with different casing
  ([PR](https://github.com/hashicorp/boundary-plugin-host-azure/pull/8))
* sessions: Fix an issue where sessions could not have more than one connection
  ([Issue](https://github.com/hashicorp/boundary/issues/2362),
  [PR](https://github.com/hashicorp/boundary/pull/2369))
* workers: Fix repeating error in logs when connected to HCP Boundary about an
  unimplemented HcpbWorkers call
  ([PR](https://github.com/hashicorp/boundary/pull/2361))
* workers: Fix a panic that could occur when `workers:create:worker-led` (e.g.
  via `boundary workers create worker-led`) was given an invalid token
  ([PR](https://github.com/hashicorp/boundary/pull/2388))
* workers: Add the ability to set API-based worker tags via the CLI
  ([PR](https://github.com/hashicorp/boundary/pull/2266))
* vault: Correctly handle Vault credential stores and libraries that are linked
  to an expired Vault token
  ([Issue](https://github.com/hashicorp/boundary/issues/2179),
  [PR](https://github.com/hashicorp/boundary/pull/2399))

## 0.10.3 (2022/08/30)

### Known Issues

* There is bug that prevents deleting an org in some circumstances. This can be
  worked around by first deleting all projects in the org, then deleting the
  org. This will be fixed in 0.11.0.

### Bug Fixes

* db: Fix an issue with migrations failing due to not updating the project_id
  value for the host plugin set
  ([Issue](https://github.com/hashicorp/boundary/issues/2349#issuecomment-1229953874),
  [PR](https://github.com/hashicorp/boundary/pull/2407)).

## 0.10.2 (2022/08/23)

### Known Issues

* There is bug that prevents deleting an org in some circumstances. This can be
  worked around by first deleting all projects in the org, then deleting the
  org. This will be fixed in 0.11.0.

### Security

* Fix security vulnerability CVE-2022-36130: Boundary up to 0.10.1 did not
  properly perform data integrity checks to ensure that host-set and
  credential-source resources being added to a target were associated with the
  same scope as the target. This could allow privilege escalation via allowing a
  user able to modify a target to provide connections to unintended hosts.
  [[HCSEC-2022-17](https://discuss.hashicorp.com/t/hcsec-2022017-boundary-allowed-access-to-host-sets-and-credential-sources-for-authorized-users-of-another-scope/43493)]

## 0.10.1 (2022/08/11)

### Bug Fixes

* db: Fix an issue with migrations affecting clusters that contain credential
  libraries or static credentials.
  ([Issue](https://github.com/hashicorp/boundary/issues/2349)),
  ([PR](https://github.com/hashicorp/boundary/pull/2351)).
* managed groups: Fix an issue where the `filter` field is not sent by admin UI
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1238)).
* host sets: Fix an issue causing host sets to not display in UI when using the
  aws plugin ([PR](https://github.com/hashicorp/boundary-ui/pull/1251))
* plugins: Fixes regression from 0.9.0 causing a failure to start when using
  multiple KMS blocks of the same type
  ([PR1](https://github.com/hashicorp/go-secure-stdlib/pull/43),
  [PR2](https://github.com/hashicorp/boundary/pull/2346))
* cli: Fixed errors related to URL detection when passing in `-attr` or
  `-secret` values that contained colons
  ([PR](https://github.com/hashicorp/boundary/pull/2353))

## 0.10.0 (2022/08/10)

### Known Issues

* Migration to this version may fail if the cluster contains credential
  libraries. This will be fixed shortly in 0.10.1.

### New and Improved

* `ssh` Target Type With Credential Injection (HCP Boundary only): Boundary has
  gained a new `ssh` target type. Using this type, username/password or SSH
  private key credentials can be sourced from `vault` credential libraries or
  `static` credentials and injected into the SSH session between a client and
  end host. This allows users to securely SSH to remote hosts while never being
  in possession of a valid credential for that target host.
* SSH Private Key Credentials: There is now an `ssh_private_key` credential type
  that allows submitting a username/private key (and optional passphrase) to
  Boundary for use with credential injection or brokering workflows.
* `boundary connect ssh` Credential Brokering Enhancements: we have extended
  support into the `boundary connect ssh` helper for brokered credentials of
  `ssh_private_key` type; the command will automatically pass the credentials to
  the `ssh` process ([PR](https://github.com/hashicorp/boundary/pull/2267)).
* `boundary authenticate`, `boundary accounts`: Enables use of `env://` and
  `file://` syntax to specify location of a password
  ([PR](https://github.com/hashicorp/boundary/pull/2325))

### Bug Fixes

* cli: Correctly cleanup plugins after exiting `boundary dev`, `boundary server`
  and `boundary database init`
  ([Issue](https://github.com/hashicorp/boundary/issues/2332),
  [PR](https://github.com/hashicorp/boundary/pull/2333)).
* `boundary accounts change-password`: Fixed being prompted for confirmation of
  the current password instead of the new one
  ([PR](https://github.com/hashicorp/boundary/pull/2325))

### Deprecations/Changes

* API Module: Changed the return types that reference interfaces into their
  expected typed definition. Type casting is only allowed against interface
  types, therefore to mitigate compiler errors please remove any type casting
  done against the return values.
  ([Issue](https://github.com/hashicorp/boundary/issues/2122),
  [PR](https://github.com/hashicorp/boundary/pull/2238))
* Targets: Rename Application credentials to Brokered credentials
  ([PR](https://github.com/hashicorp/boundary/pull/2260)).
* Host plugins: Plugin-type host catalogs/sets/hosts now use typed prefixes for
  any newly-created resources. Existing resources will not be affected.
  ([PR](https://github.com/hashicorp/boundary/pull/2256))
* Credential stores: Static-type credential stores/credentials now use typed
  prefixes for any newly-created resources. Existing resources will not be
  affected. ([PR](https://github.com/hashicorp/boundary/pull/2256))
* Change of behavior on `-token` flag in CLI: Passing a token this way can
  reveal the token to any user or service that can look at process information.
  This flag must now reference a file on disk or an env var. Direct usage of the
  `BOUNDARY_TOKEN` env var is also deprecated as it can show up in environment
  information; the `env://` format now supported by the `-token` flag causes the
  Boundary process to read it instead of the shell so is safer.
  ([PR](https://github.com/hashicorp/boundary/pull/2327))
* Change of behavior on `-password` flag in CLI: The same change made above for
  `-token` has also been applied to `-password` or, for supporting resource
  types, `-current-password` and `-new-password`.
  ([PR](https://github.com/hashicorp/boundary/pull/2327))

## 0.9.1 (2022/07/06)

### New and Improved

* `azure` host plugin: Support multiple MSI identities
  ([PR](https://github.com/hashicorp/go-kms-wrapping/pull/97))

### Bug Fixes

* scheduler: Fix regression causing controller names of less than 10 characters
  to fail to register jobs
  ([PR](https://github.com/hashicorp/boundary/pull/2226)).
* sessions: Fix an additional case from the changes in the 0.8.x series that
  could result in sessions never moving from `canceling` state to terminated.
  ([PR](https://github.com/hashicorp/boundary/pull/2229))
* The plugin execution_dir configuration parameter is now respected by kms plugins too
  ([PR](https://github.com/hashicorp/boundary/pull/2239)).

### Deprecations/Changes

* sessions: The default connect limit for new sessions changed from 1 to unlimited (-1).
  Specific connection limits is an advanced feature of Boundary and this setting is
  more friendly for new users.
  ([PR](https://github.com/hashicorp/boundary/pull/2234))

## 0.9.0 (2022/06/20)

### Known Issues

* If a controller's defined name in a configuration file is less than 10
  characters, errors may be seen on startup related to registration of jobs.
  This is a regression in this version and will be fixed in the next release.

### New and Improved

* PKI Workers: This release introduces a new worker type `pki` which
  authenticates to Boundary using a new certificate-based method, allowing for
  worker deployment without using a shared KMS.
* Credentials: This release introduces a new credential store type `static`,
  which simply takes in a user-supplied credential and stores it (encrypted)
  directly in Boundary. Currently, the `static` credential store can hold
  credentials of type `username_password`. These credentials can act as
  credential sources for targets, similar to credential libraries from the
  `vault` credential store, and thus can be brokered to users at session
  authorization time. ([PR](https://github.com/hashicorp/boundary/pull/2174))
* `boundary connect` Credential Brokering Integration: we have extended integration
  into the `boundary connect` helpers. A new `sshpass` style has been added to the
  `ssh` helper, when used, if the credential contains a username/password and `sshpass`
  is installed, the command will automatically pass the credentials to the `ssh` process.
  Additionally, the default `ssh` helper will now use the `username` of the brokered credential.
  ([PR](https://github.com/hashicorp/boundary/pull/2191)).
* controller: Improve response time for listing sessions.
  This also creates a new periodic job that will delete terminated
  sessions after 1 hour.
  See Deprecations/Changes for some additional details.
  ([PR](https://github.com/hashicorp/boundary/pull/2160)).
* event filtering: Change event filters to use lowercase and snake case for data
  elements like the rest of Boundary filters do.
* ui: Use include_terminated flag for listing sessions.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1126)).
* ui: Add Quick Setup onboarding guide.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1140)).

### Bug Fixes

* The plugin execution_dir configuration parameter is now respected.
  ([PR](https://github.com/hashicorp/boundary/pull/2183)).
* ui: Fix Users page not updating fields correctly.
  ([PR](https://github.com/hashicorp/boundary-ui/pull/1105)).

### Deprecations/Changes

* Targets: Removes support for `credential libraries` with respect to Target resources.
  The `library` `fields` and `actions` were deprecated in [Boundary 0.5.0](#050-20210802),
  please use `credential sources` instead. See changelog referenced above for
  more details ([PR](https://github.com/hashicorp/boundary/pull/1533)).
* Credential Libraries: The `user_password` credential type has been renamed to
  `username_password` to remove any inconsistency over what the credential type is.
  All existing `user_password` typed credential libraries will be migrated to
  `username_password` ([PR](https://github.com/hashicorp/boundary/pull/2154)).
* controller: Change the default behavior of the session list endpoint
  to no longer include sessions in a terminated state and introduces
  a new query parameter/cli flag to include the terminated sessions.
  This also removes the connection information from the list response.
  ([PR](https://github.com/hashicorp/boundary/pull/2160)).
* Anonymous user permissions: In order to reduce the risk of accidental and
  unintended granting of permissions to anonymous users, the permissions system
  now only allows certain actions on certain resources to be assigned to the
  anonymous user; currently these are the same permissions as assigned in
  Boundary's default role permissions. If other use-cases arise this list can be
  expanded. See [the
  documentation](https://www.developer.hashicorp.com/boundary/docs/rbac/assignable-permissions)
  for more details.

## 0.8.1 (2022/05/13)

### Bug Fixes

* controller: Do not shut down cluster listener when it receives an invalid
  packet ([Issue](https://github.com/hashicorp/boundary/issues/2072),
  [PR](https://github.com/hashicorp/boundary/pull/2073))
* session: update cancel_session() function to check for terminated state
  ([Issue](https://github.com/hashicorp/boundary/issues/2064),
  [PR](https://github.com/hashicorp/boundary/pull/2065))

## 0.8.0 (2022/05/03)

### New and Improved
* metrics: Provide metrics for controllers and workers
* controller: Add health endpoint ([PR](https://github.com/hashicorp/boundary/pull/1882))
* controller: Improve response time for listing sessions and targets.
  ([PR](https://github.com/hashicorp/boundary/pull/2049))
* ui: Add support for worker filters in targets
* ui: Add manual refresh button in sessions list
* Audit events are no longer a WIP ([PR](https://github.com/hashicorp/boundary/pull/2031)).

### Bug Fixes

* worker: create new error to prevent `event.newError: missing error: invalid
  parameter` and handle session cancel with no TOFU token
  ([Issue](https://github.com/hashicorp/boundary/issues/1902),
  [PR](https://github.com/hashicorp/boundary/pull/1929))
* controller: Reconcile DEKs with existing scopes
  ([Issue](https://github.com/hashicorp/boundary/issues/1856),
  [PR](https://github.com/hashicorp/boundary/pull/1976))
* controller: Fix for retrieving sessions that could result in incomplete
  results when there is a large number (10k+) of sessions.
  ([PR](https://github.com/hashicorp/boundary/pull/2049))
* session: update session state trigger to prevent transitions to invalid states
  ([Issue](https://github.com/hashicorp/boundary/issues/2040),
  [PR](https://github.com/hashicorp/boundary/pull/2046))

## 0.7.6 (2022/03/15)

### Bug Fixes

* sessions: Sessions and session connections have been refactored to better
isolate transactions and prevent resource contention that caused deadlocks.
([Issue](https://github.com/hashicorp/boundary/issues/1812),
  [PR](https://github.com/hashicorp/boundary/pull/1919))
* scheduler: Fix bug that causes erroneous logs when racing controllers
  attempted to run jobs
  ([Issue](https://github.com/hashicorp/boundary/issues/1903),
  [PR](https://github.com/hashicorp/boundary/pull/1914)).

## 0.7.5 (2022/02/17)

### New and Improved

* cli: Update authentication examples to remove password flag and make
  subcommend selection a bit clearer
  ([PR](https://github.com/hashicorp/boundary/pull/1835))
* Data Warehouse: Add addresses on plugin based hosts to the database warehouse.
  3 new dimension tables have been added including `wh_network_address_group`
  (which is now referenced by `wh_host_dimension`),
  `wh_network_address_dimension`, and `wh_network_address_group_membership`.
  ([PR](https://github.com/hashicorp/boundary/pull/1855))
* ui: Add support for dynamic host catalog. AWS and Azure plugin-based CRUD operations.

### Bug Fixes

* targets: Specifying a plugin based host id when authorizing a session
  now works. ([PR](https://github.com/hashicorp/boundary/pull/1853))
* targets: DNS names are now properly parsed when selecting an endpoint
  for authorizing a session.
  ([PR](https://github.com/hashicorp/boundary/pull/1849))
* hosts: Static hosts now include the host sets they are in.
  ([PR](https://github.com/hashicorp/boundary/pull/1828))

## 0.7.4 (2022/01/18)

### Deprecations/Changes

* In newly-created scopes, if default role creation is not disabled, the roles
  will now contain a grant to allow listing targets. This will still be subject
  to listing visibility rules, so only targets the user is granted some action
  on (such as `authorize-session`) will be returned.

### New and Improved

* config: The `description` field for workers now supports being set
  from environment variables or a file on disk
  ([PR](https://github.com/hashicorp/boundary/pull/1783))
* config: The `max_open_connections` field for the database field in controllers now supports being set
  from environment variables or a file on disk
  ([PR](https://github.com/hashicorp/boundary/pull/1776))
* config: The `execution_dir` field for plugins now supports being set from environment variables
  or a file on disk.([PR](https://github.com/hashicorp/boundary/pull/1772))
* config: Add support for reading worker controllers off of environment
  variables as well as files. ([PR](https://github.com/hashicorp/boundary/pull/1765))
* config: The `description` field for controllers now supports being set
  from environment variables or a file on disk
  ([PR](https://github.com/hashicorp/boundary/pull/1766))
* config: Add support for reading worker tags off of environment variables
  as well as files. ([PR](https://github.com/hashicorp/boundary/pull/1758))
* config: Add support for go-sockaddr templates to Worker and Controller
  addresses. ([PR](https://github.com/hashicorp/boundary/pull/1731))
* controllers/workers: Add client IP to inbound request information which is included in
  Boundary events ([PR](https://github.com/hashicorp/boundary/pull/1678))
* host: Plugin-based host catalogs will now schedule updates for all
  of its host sets when its attributes are updated.
  ([PR](https://github.com/hashicorp/boundary/pull/1736))
* scopes: Default roles in newly-created scopes now contain a grant to allow
  listing targets. ([PR](https://github.com/hashicorp/boundary/pull/1803))
* plugins/aws: AWS plugin based hosts now include DNS names in addition to the
  IP addresses they already provide.

### Bug Fixes
* session: Fix duplicate sessions and invalid session state transitions. ([PR](https://github.com/hashicorp/boundary/pull/1793))

## 0.7.3 (2021/12/16)

### Bug Fixes

* target: Fix permission bug which prevents the UI from being able to add and remove
  host sources on a target. ([PR](https://github.com/hashicorp/boundary/pull/1794))
* credential: Fix panic during credential issue when a nil secret is received. This can
  occur when using the Vault KV backend which returns a nil secret and no error if the
  secret does not exist. ([PR](https://github.com/hashicorp/boundary/pull/1798))

## 0.7.2 (2021/12/14)

### Security

* Boundary now uses Go 1.17.5 to address a security vulnerability (CVE-2021-44716) where
  an attacker can cause unbounded memory growth in a Go server accepting HTTP/2 requests.
  See the [Go announcement](https://groups.google.com/g/golang-announce/c/hcmEScgc00k) for
  more details. ([PR](https://github.com/hashicorp/boundary/pull/1789))

## 0.7.1 (2021/11/18)

### Bug Fixes

* db: Fix panic invoking the CLI on Windows. Some changes to how the binary is
  initialized resulted in running some functions on every startup that looked
  for some embedded files. However, Go's embed package does not use OS-specific
  path separators, so a mismatch between path separators caused a failure in the
  function. ([PR](https://github.com/hashicorp/boundary/pull/1733))

## 0.7.0 (2021/11/17)

### Deprecations/Changes

* tls: Boundary's support for TLS 1.0/1.1 on the API listener was broken. Rather
  than fix this, we are simply not supporting TLS 1.0/1.1 as they are insecure.

### New and Improved

* Boundary now supports dynamic discovery of host resources using our (currently
  internal) new plugin system. See the
  [documentation](https://www.developer.hashicorp.com/boundary/docs) for configuration
  instructions. Currently, only Azure and AWS are supported, but more providers
  will be following in future releases.
* workers: The existing worker connection replay prevention logic has been
  enhanced to be more robust against attackers that have decryption access to
  the shared `worker-auth` KMS key
  ([PR](https://github.com/hashicorp/boundary/pull/1641))

### Bug Fixes

* tls: Support TLS 1.2 for more clients. This was broken for some clients due to
  a missing mandated cipher suite of the HTTP/2 (`h2`) specification that could
  result in no shared cipher suites between the Boundary API listener and those
  clients. ([PR](https://github.com/hashicorp/boundary/pull/1637))
* vault: Fix credential store support when using Vault namespaces
  ([Issue](https://github.com/hashicorp/boundary/issues/1597),
  [PR](https://github.com/hashicorp/boundary/pull/1660))

## 0.6.2 (2021/09/27)

### Deprecations/Changes

* permissions: Fix bug in _Host Sets_ service that authenticated requests
  againist incorrect grant actions. This bug affects the _SetHosts_, _AddHosts_
  and _RemoveHosts_ paths that do not have wildcard (`*`) action grants.
  If affected, please update grant actions as follows:
* * `set-host-sets` -> `set-hosts`
* * `add-host-sets` -> `add-hosts`
* * `remove-host-sets` -> `remove-hosts`
  ([PR](https://github.com/hashicorp/boundary/pull/1549)).
* Removes support for the `auth-methods/<id>:authenticate:login` action that was
  deprecated in [Boundary 0.2.0](#020-20210414), please use
  `auth-methods/<id>:authenticate` instead.
  ([PR](https://github.com/hashicorp/boundary/pull/1534)).
* Removes support for the `credential` field within `auth-methods/<id>:authenticate`
  action. This field was deprecated in [Boundary 0.2.0](#020-20210414), please use
  `attributes` instead.
  ([PR](https://github.com/hashicorp/boundary/pull/1534)).

## 0.6.1 (2021/09/14)

### Bug Fixes

* grants: Fix issue where `credential-store`, `credential-library`, and
  `managed-group` would not be accepted as specific `type` values in grant
  strings. Also, fix authorized actions not showing `credential-store` values in
  project scope output. ([PR](https://github.com/hashicorp/boundary/pull/1524))
* actions: Fix `sessions` collection actions not being visible when reading a
  scope ([PR](https://github.com/hashicorp/boundary/pull/1527))
* credential stores: Fix credential stores not showing authorized collection
  actions ([PR](https://github.com/hashicorp/boundary/pull/1530))

## 0.6.0 (2021/09/03)

### New and Improved

* ui: Reflect user authorized actions in the UI:  users now see only actionable
  items for which they have permissions granted.
* ui: Icons refreshed for a friendlier look and feel.

### Bug Fixes

* controller: Fix issue with recursive listing across services when using the
  unauthenticated user (`u_anon`) with no token and the list was started in a
  scope where the user does not have permission
  ([PR](https://github.com/hashicorp/boundary/pull/1478))
* grants: Fix grant format `type=<type>;output_fields=<fields>` with no action
  specified. In some code paths this format would trigger an error when
  validating even though it is correctly handled within the ACL code.
  ([PR](https://github.com/hashicorp/boundary/pull/1474))
* targets: Fix panic when using `boundary targets authorize-session`
  ([Issue](https://github.com/hashicorp/boundary/issues/1488),
  [PR](https://github.com/hashicorp/boundary/pull/1496))

## 0.5.1 (2021/08/16)

### New and Improved

* Data Warehouse: Add OIDC auth method and accounts to the database warehouse.
  Four new columns have been added to the `wh_user_dimension` table:
  `auth_method_external_id`, `auth_account_external_id`,
  `auth_account_full_name`, and `auth_account_email`.
  ([PR](https://github.com/hashicorp/boundary/pull/1455))

### Bug Fixes

* events: Fix panic when using the `hclog-text` event's format.
  ([PR](https://github.com/hashicorp/boundary/pull/1456))
* oidc managed groups: Allow colons in selector paths
  ([PR](https://github.com/hashicorp/boundary/pull/1453))

## 0.5.0 (2021/08/02)

### Deprecations/Changes

* With respect to Target resources, two naming changes are taking place. Note
  that these are not affecting the resources themselves, only the fields on
  Target resources that map them to targets:
* * _Credential Libraries_: In Target definitions, the field referring to
    attached credential libraries is being renamed to the more abstract
    _credential sources_. In the future Boundary will gain the ability to
    internally store static credentials that are not generated or fetched
    dynamically, and the _sources_ terminology better reflects that the IDs
    provided are a source of credentials, whether via dynamic generation or via
    the credentials themselves. This will allow a paradigm similar to
    `principals` with roles, where the principal IDs can be a users, groups, and
    managed groups, rather than having them split out, and should result in an
    easier user experience once those features roll out compared to having
    separate flags and fields. In this 0.5 release the Boundary CLI has gained
    parallel `application-credential-source` flags to the existing
    `application-credential-library` flags, as well as `boundary targets
    add/remove/set-credential-sources` commands that parallel `boundary targets
    add/remove/set-credential-libraries` commands. This parallelism extends to
    the API actions and the grants system. In 0.6, the _library_ versions of
    these commands, flags, and actions will be removed.
* * _Host Sets_: Similarly, in Target definitions, the field referring to
    attached host sets is being renamed to the more abstract _host sources_. In
    the future Boundary will allow attaching some host types directly, and
    possibly other mechanisms for gathering hosts for targets, so the _sources_
    terminology better reflects that the IDs provided are a source of hosts,
    whether via sets or via the hosts themselves. Like with credential sources,
    in this 0.5 release the Boundary CLI and API have gained parallel API
    actions and fields, and the _set_ versions of these will be removed in 0.6.

### New and Improved

* OIDC Accounts: When performing a `read` on an `oidc` type account, the
  original token and userinfo claims are provided in the output. This can make
  it significantly easier to write filters to create [managed
  groups](https://www.developer.hashicorp.com/boundary/docs/rbac/users/managed-groups).
  ([PR](https://github.com/hashicorp/boundary/pull/1419))
* Controllers will now mark connections as closed in the database if the worker
  has not reported its status; this can be seen as the controller counterpart to
  the worker-side session cleanup functionality released in 0.4.0. As with the
  worker, the timeout for this behavior is 15s.
* Workers will shut down connections gracefully upon shutdown of the worker,
  both closing the connection and sending a request to mark the connection as
  closed in the database.
* Pressing CTRL-C (or sending a SIGINT) when Boundary is already shutting
  down due to a CTRL-C or interrupt will now cause Boundary to immediately shut
  down non-gracefully. This may leave various parts of the Boundary deployment
  (namely sessions or connections) in an inconsistent state.

* Events: Boundary has moved from writing hclog entries to emitting events.
  There are four types of Boundary events: `error`, `system`, `observation` and
  `audit`. All events are emitted as
  [cloudevents](https://github.com/cloudevents/spec/blob/v1.0.1/spec.md) and we
  support both a `cloudevents-json` format and custom Boundary
  `cloudevents-text` format.

  **Notes**:
  * There are still a few lingering hclog bits within Boundary. If you wish to
    only output json from Boundary logging/events then you should specify both
    `"-log-format json"` and `"-event-format cloudevents-json"` when starting
    Boundary.
  * Filtering events: hclog log levels have been replaced by optional sets
    of allow and deny event
    [filters](https://www.developer.hashicorp.com/boundary/docs/filtering) which are
    specified via configuration, or in the case of "boundary dev" there are new
    new cmd flags.
  * Observation events are MVP and contain a minimal set of observations about a
    request. Observations are aggregated for each request, so only one
    observation event will be emitted per request. We anticipate that a rich set
    of aggregate data about each request will be developed over time.
  * Audit events are a WIP and will only be emitted if they are both enabled
    and the env var `BOUNDARY_DEVELOPER_ENABLE_EVENTS` equals true.  We
    anticipate many changes for audit events before they are generally available
    including what data is included and different options for
    redacting/encrypting that data.


  PRs:
    [hclog json,text formats](https://github.com/hashicorp/boundary/pull/1440),
    [log adapters](https://github.com/hashicorp/boundary/pull/1434),
    [unneeded log deps](https://github.com/hashicorp/boundary/pull/1433),
    [update eventlogger](https://github.com/hashicorp/boundary/pull/1411),
    [convert from hclog to events](https://github.com/hashicorp/boundary/pull/1409),
    [event filtering](https://github.com/hashicorp/boundary/pull/1404),
    [cloudevents node](https://github.com/hashicorp/boundary/pull/1390),
    [system events](https://github.com/hashicorp/boundary/pull/1360),
    [convert errors to events](https://github.com/hashicorp/boundary/pull/1358),
    [integrate events into servers](https://github.com/hashicorp/boundary/pull/1355),
    [event pkg name](https://github.com/hashicorp/boundary/pull/1284),
    [events using ctx](https://github.com/hashicorp/boundary/pull/1277),
    [add eventer](https://github.com/hashicorp/boundary/pull/1276),
    [and base event types](https://github.com/hashicorp/boundary/pull/1275)
### Bug Fixes

* config: Fix error when populating all `kms` purposes in separate blocks (as
  well as the error message)
  ([Issue](https://github.com/hashicorp/boundary/issues/1305),
  [PR](https://github.com/hashicorp/boundary/pull/1384))
* server: Fix panic on worker startup failure when the server was not also
  configured as a controller
  ([PR](https://github.com/hashicorp/boundary/pull/1432))

### New and Improved

* docker: Add support for muti-arch docker images (amd64/arm64) via Docker buildx

## 0.4.0 (2021/06/29)

### New and Improved

* Credential Stores: This release introduces Credential Stores, with the first
  implementation targeting Vault. A credential store can be created that accepts
  a Vault periodic token (which it will keep refreshed) and connection
  information allowing it to make requests to Vault.
* Credential Libraries: This release introduces Credential Libraries, with the
  first implementation targeting Vault. Credential libraries describe how to
  make a request to fetch a credential from the credential store. The first
  credential library is the `generic` type that takes in a user-defined request
  body to send to Vault and thus can work for any type of Vault secrets engine.
  When a credential library is used to fetch a credential, if the credential
  contains a lease, Boundary will keep the credential refreshed, and revoke the
  credential when the session that requested it is finished.
* Credential Brokering: Credential libraries can be attached to targets; when a
  session is authorized against that target, a credential will be fetched from
  the library that is then relayed to the client. The client can then use this
  information to make a connection, allowing them to gain the benefit of dynamic
  credential generation from Vault, but without needing their own Vault
  login/token (see NOTE below).
* `boundary connect` Credential Brokering Integration: Additionally, we have
  started integration into the `boundary connect` helpers, starting in this
  release with the Postgres helper; if the credential contains a
  username/password and `boundary connect postgres` is the helper being used,
  the command will automatically pass the credentials to the `psql` process.
* The worker will now close any existing proxy connections it is handling when
  it cannot make a status request to the controller. The timeout for this
  behavior is currently 15 seconds.

NOTE: When using credential brokering, remember that if the user can connect
directly to the end resource, they can use the brokered username and password
via that direct connection to skip Boundary. This isn't any different from
normal Boundary behavior (if a user can directly connect, they can bypass
Boundary) but it's worth repeating.

### Bug Fixes

* scheduler: removes a Postgres check constraint, on the length of the controller name,
  causing an error when the scheduler attempts to run jobs
  ([Issue](https://github.com/hashicorp/boundary/issues/1309),
  [PR](https://github.com/hashicorp/boundary/pull/1310)).
* Docker: update entrypoint script to handle more Boundary subcommands for
  better UX

## 0.3.0 (2021/06/08)

### Deprecations/Changes

* `password` account IDs: When the `oidc` auth method came out, accounts were
  given the prefix `acctoidc`. Unfortunately, accounts in the `password` method
  were using `apw`...oops. We're standardizing on `acct` and have updated the
  `password` method to generate new IDs with `acctpw` prefixes.
  Previously-generated prefixes will continue to work.

### New and Improved

* oidc: The new Managed Groups feature allows groups of accounts to be created
  based on an authenticating user's JWT or User Info data. This data uses the
  same filtering syntax found elsewhere in Boundary to provide a rich way to
  specify the criteria for group membership. Once defined, authenticated users
  are added to or removed from these groups as appropriateds each time they
  authenticate. These groups are treated like other role principals and can be
  added to roles to provide grants to users.
* dev: Predictable IDs in `boundary dev` mode now extend to the accounts created
  in the default `password` and `oidc` auth methods.
* mlock: Add a Docker entrypoint script and modify Dockerfiles to handle mlock
  in a fashion similar to Vault
  ([PR](https://github.com/hashicorp/boundary/pull/1269))

## 0.2.3 (2021/05/21)

### Deprecations/Changes

* The behavior when `cors_enabled` is not specified for a listener is changing
  to be equivalent to a `cors_allowed_origins` value of `*`; that is, accept all
  origins. This allows Boundary, by default, to have the admin UI and desktop
  client work without further specification of origins by the operator. This is
  only affecting default behavior; if `cors_enabled` is explicitly set to
  `true`, the behavior will be the same as before. This had been changed in
  v0.2.1 due to a bug found in v0.2.0 that caused all origins to always be
  allowed, but fixing that bug exposed that the default behavior was difficult
  for users to configure to simply get up and running.
* If a `cancel` operation is run on a session already in a canceling or
  terminated state, a `200` and the session information will be returned instead
  of an error.

### New and Improved

* sessions: Return a `200` and session information when canceling an
  already-canceled or terminated session
  ([PR](https://github.com/hashicorp/boundary/pull/1243))

### Bug Fixes

* cors: Change the default allowed origins when `cors_enabled` is not specified
  to be `*`. ([PR](https://github.com/hashicorp/boundary/pull/1249))

## 0.2.2 (2021/05/17)

### New and Improved

* Inline OIDC authentication flow:  when the OIDC authentication flow succeeds,
  the third-party provider browser window is automatically closed and the user
  is returned to the admin UI.

### Bug Fixes

* oidc: If provider returns an `aud` claim as a `string` or `[]string`,
  Boundary will properly parse the claims JSON.
  ([Issue](https://github.com/hashicorp/cap/issues/37),
  [PR](https://github.com/hashicorp/boundary/pull/1231))
* sessions: Clean up connections that are dangling after a worker dies (is
  restarted, powered off, etc.) This fixes some cases where a session never goes
  to `terminated` state because connections are not properly marked closed.
  ([Issue 1](https://github.com/hashicorp/boundary/issues/894), [Issue
  2](https://github.com/hashicorp/boundary/issues/1055),
  [PR](https://github.com/hashicorp/boundary/pull/1220))
* sessions: Add some missing API-level checks when session cancellation was
  requested. It's much easier than interpreting the domain-level check failures.
  ([PR](https://github.com/hashicorp/boundary/pull/1223))
* authenticate: When authenticating with OIDC and `json` format output, the
  command will no longer print out a notice that it's opening your web browser
  ([Issue](https://github.com/hashicorp/boundary/issues/1193),
  [PR](https://github.com/hashicorp/boundary/pull/1213))

## 0.2.1 (2021/05/05)

### Deprecations/Changes

* API `delete` actions now result in a `204` status code and no body when
  successful. This was not the case previously due to a technical limitation
  which has now been solved.
* When using a `delete` command within the CLI we now either show success or
  treat the `404` error the same as any other `404` error, that is, it results
  in a non-zero status code and an error message. This makes `delete` actions
  behave the same as other commands, all of which pass through errors to the
  CLI. Given `-format json` capability, it's relatively easy to perform a check
  to see whether an error was `404` or something else from within scripts, in
  conjunction with checking that the returned status code matches the API error
  status code (`1`).
* When outputting from the CLI in JSON format, the resource information under
  `item` or `items` (depending on the action) now exactly matches the JSON sent
  across the wire by the controller, as opposed to matching the Go SDK
  representation which could result in some extra fields being shown or fields
  having Go-specific types. This includes `delete` actions which previously
  would show an object indicating existence, but now show no `item` on success
  or the API's `404` error.
* Permissions in new scope default roles have been updated to include support
  for `list`, `read:self`, and `delete:self` on `auth-token` resources. This
  allows a user to list and manage their own authentication tokens. (As is the
  case with other resources, `list` will still be limited to returning tokens on
  which the user has authorization to perform actions, so granting this
  capability does not automatically give user the ability to list other users'
  authentication tokens.)

### New and Improved

* permissions: Improving upon the work put into 0.2.0 to limit the fields that
  are returned when listing as the anonymous user, grants now support a new
  `output_fields` section. This takes in a comma-delimited (or in JSON format,
  array) set of values that correspond to the JSON fields returned from an API
  call (for listing, this will be applied to each resource under the `items`
  field). If specified for a given ID or resource type (and scoped to specific
  actions, if included), only the given values will be returned in the output.
  If no `output_fields` are specified, the defaults are used. For authenticated
  users this defaults to all fields; for `u_anon` this defaults to the fields
  useful for navigating to and authenticating to the system. In either case,
  this is overridable. See the [permissions
  documentation](https://www.developer.hashicorp.com/boundary/docs/rbac)
  for more information on why and when to use this. This currently only applies
  to top-level fields in the response.
* cli/api/sdk: Add support to request additional OIDC claims scope values from
  the OIDC provider when making an authentication request.
  ([PR](https://github.com/hashicorp/boundary/pull/1175)).

  By default, Boundary only requests the "openid" claims scope value. Many
  providers, like Okta and Auth0 for example, will not return the standard claims
  of email and name when you request the default claims scope (openid).

  Boundary uses the standard email and name claims to populate an OIDC
  account's `Email` and `FullName` attributes. If you'd like these account
  attributes populated, you'll need to reference your OIDC provider's documentation
  to learn which claims scopes are required to have these claims returned during
  the authentication process.

  Boundary now provides a new OIDC auth method parameter `claims_scopes` which
  allows you to add multiple additional claims scope values to an OIDC auth
  method configuration.

  For information on claims scope values see: [Scope Claims in the OIDC
  specification](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims)

* cli: Match JSON format output with the across-the-wire API JSON format
  ([PR](https://github.com/hashicorp/boundary/pull/1155))
* api: Return `204` instead of an empty object on successful `delete` operations
  ([PR](https://github.com/hashicorp/boundary/pull/1155))
* actions: The new `no-op` action allows a grant to be given to a principals
  without conveying any actionable result. Since resources do not appear in list
  results if the principal has no actions granted on that resource, this can be
  used to allow principals to see values in list results without also giving
  `read` or other capabilities on the resources. The default scope permissions
  have been updated to convey `no-op,list` instead of `read,list`.
  ([PR](https://github.com/hashicorp/boundary/pull/1138))
* cli/api/sdk: User resources have new attributes for:
  * Primary Account ID
  * Login Name
  * Full Name
  * Email

  These new user attributes correspond to attributes from the user's primary
  auth method account. These attributes will be empty when the user has no
  account in the primary auth method for their scope, or there is no designated
  primary auth method for their scope.
* cli: Support for reading and deleting the user's own token via the new
  `read:self` and `delete:self` actions on auth tokens. If no token ID is
  provided, the stored token's ID will be used (after prompting), or `"self"`
  can be set as the value of the `-id` parameter to trigger this behavior
  without prompting. ([PR](https://github.com/hashicorp/boundary/pull/1162))
* cli: New `logout` command deletes the current token in Boundary and forgets it
  from the local system credential store, respecting `-token-name`
  ([PR](https://github.com/hashicorp/boundary/pull/1134))
* config: The `name` field for workers and controllers now supports being set
  from environment variables or a file on disk
  ([PR](https://github.com/hashicorp/boundary/pull/1181))

### Bug Fixes

* cors: Fix allowing all origins by default
  ([PR](https://github.com/hashicorp/boundary/pull/1134))
* cli: It is now an error to run `boundary database migrate` on an uninitalized db.
  Use `boundary database init` instead.
  ([PR](https://github.com/hashicorp/boundary/pull/1184))
* cli: Correctly honor the `-format` flag when running `boundary database init`
  ([PR](https://github.com/hashicorp/boundary/pull/1204))

## 0.2.0 (2021/04/14)

### Known Issues

* By default, CORS support will allow all origins. This is due to a bug in how
  the set of allowed origins was processed, in conjunction with changes to CORS
  behavior to automatically include the origin of the Desktop Client. This will
  be fixed in 0.2.1. In the meantime, this can be worked around by either
  explicitly disabing CORS with `cors_enabled = false` in the `listener` config
  block with purpose `api`; or setting a `cors_allowed_origins` field to have
  values other than `serve://boundary` (including values that do not map to any
  real origin).

### Deprecations/Changes

* The `auth-methods/<id>:authenticate:login` action is deprecated and will be
  removed in a few releases. (Yes, this was meant to deprecate the
  `authenticate` action; apologies for going back on this!) To better support
  future auth methods, and especially the potential for plugins, rather than
  defining custom actions on the URL path the `authenticate` action will consume
  both a map of parameters but also a `command` parameter that specifies the
  type of command. This allows workflows that require multiple steps, such as
  OIDC, to not require custom subactions. Additionally, the `credentials` map in
  the `authenticate` action has been renamed `attributes` to better match other
  types of resources. `credentials` will still work for now but will be removed
  in a few releases. Finally, in the Go SDK, the `Authenticate` function now
  requires a `command` value to be passed in.
* Related to the above change, the output of an API
  `auth-methods/<id>:authenticate` call will return the given `command` value
  and a map of attributes that depend on the given command. On the SDK side, the
  output of the `Authenticate` function returns a map, from which a concrete
  type can be easily umarshaled (see the updated `authenticate password` command
  for an example).
* Anonymous scope/auth method listing: When listing auth methods and scopes
  without authentication (that is, as the anonymous user `u_anon`), only
  information necessary for navigation to an auth method and authenticating to
  the auth method is now output. Granting `u_anon` list access to other resource
  types will not currently filter any information out.

### New and Improved

* cli/api/sdk: New OIDC auth method type added with support for create, read,
  update, delete, and list (see new cli `oidc` subcommands available on CRUDL
  operations for examples), as well as the ability to authenticate against it
  via the SDK, CLI, admin UI, and desktop client.
  ([PR](https://github.com/hashicorp/boundary/pull/1090))
* server: When performing recursive listing, `list` action is no longer required
  to be granted to the calling user. Instead, the given scope acts as the root
  point (so only results under that scope will be shown), and `list` grant is
  evaluated per-scope. ([PR](https://github.com/hashicorp/boundary/pull/1016))
* database init: If the database is already initialized, return 0 as the exit
  code. This matches how the `database migrate` command works.
  ([PR](https://github.com/hashicorp/boundary/pull/1033))

### Bug Fixes

* server: Roles for auto generated scopes are now generated at database init.
  ([PR](https://github.com/hashicorp/boundary/pull/996))
* cli: Don't panic on certain commands when outputting in `json` format
  ([Issue](https://github.com/hashicorp/boundary/pull/992),
  [PR](https://github.com/hashicorp/boundary/pull/1095))

## 0.1.8 (2021/03/10)

### Known Issues

These are specific known issues in the release that we feel are impactful enough
to call out in this changelog. The full set of open issues is on GitHub.

* cli: When authenticating, changing a password, or a couple of other specific
  actions on the CLI, if the output format is specified as `json`, the command
  will panic (after the API call executes). This is due to a preexisting bug
  that was exposed by the JSON changes described in the changes section below.
  Although most of our CLI-level tests operate on `json`-format output, because
  our CLI-level tests use the token helper during execution, the authentication
  test was using the normal table output since the output was ignored anyways.
  As a result, our CLI tests did not catch this panic. Our apologies, and we
  will fix this in the next release.
* Initially Created Scopes: Starting in 0.1.6, When initial scopes are created
  when executing `boundary database init`, the associated admin roles aren't
  created. The intended behavior is to have a role which granted the auto
  created admin the grant `"id=*;type=*;actions=*"` for each auto generated
  scope.  To set your data to the intended state you can add a role for the
  admin user in the generated scopes.  An outline of the steps to do this can
  be found in this
  [gist](https://gist.github.com/talanknight/98492dc68d894f67742086eb41fdb506).
  This will be fixed in the next release.

### Changes/Deprecations

* sdk (Go API library): A few functions have changed places. Notably, instead of
  `ResponseMap()` and `ResponseBody()`, resources simply expose `Response()`.
  This higher-level response object contains the map and body, and also exposes
  `StatusCode()` in place of indivdidual resources.
  ([PR](https://github.com/hashicorp/boundary/pull/962))
* cli: In `json` output format, a resource item is now an object under the
  top-level key `item`; a list of resource items is now an list of objects under
  the top-level key `items`. This preserves the top level for putting in other
  useful information later on (and the HTTP status code is included now).
  ([PR](https://github.com/hashicorp/boundary/pull/962))
* cli: In `json` output format, errors are now serialized as a JSON object with
  an `error` key instead of outputting normal text
  ([PR](https://github.com/hashicorp/boundary/pull/962))
* cli: All errors, including API errors, are now written to `stderr`. Previously
  in the default table format, API errors would be written to `stdout`.
  ([PR](https://github.com/hashicorp/boundary/pull/962))
* cli: Error return codes have been standardized across CLI commands. An error
  code of `1` indicates an error generated from the actual controller API; an
  error code of `2` is an error encountered due to the CLI command's logic; and
  an error code of `3` indicates an error that was caused due to user input to
  the command. (There is some nuance sometimes whether an error is really due to
  user input or not, but we attempt to be consistent.)
  ([PR](https://github.com/hashicorp/boundary/pull/976))

### New and Improved

* list filtering: Listing now supports filtering results before being returned
  to the user. The filtering takes place server side and uses boolean
  expressions against the JSON representation of returned items. See [the
  documentation](https://www.developer.hashicorp.com/boundary/docs/filtering)
  for more details. ([PR 1](https://github.com/hashicorp/boundary/pull/952))
  ([PR 2](https://github.com/hashicorp/boundary/pull/957))
  ([PR 3](https://github.com/hashicorp/boundary/pull/967))
* server: Officially support reloading TLS parameters on `SIGHUP`. (This likely
  worked before but wasn't fully tested.)
  ([PR](https://github.com/hashicorp/boundary/pull/959))
* server: On `SIGHUP`, [worker
  tags](https://www.developer.hashicorp.com/boundary/docs/workers/worker-tags) will be
  re-parsed and new values used
  ([PR](https://github.com/hashicorp/boundary/pull/959))
* server: In addition to the existing `tls_min_version` listener configuration
  value, `tls_max_version` is now supported. This should generally be left blank
  but can be useful for situations where e.g. a load balancer has broken TLS 1.3
  support, or does not support TLS 1.3 and flags it as a disallowed value.

## 0.1.7 (2021/02/16)

*Note:* This release fixes an upgrade issue affecting users on Postgres 11
upgrading to 0.1.5 or 0.1.6 and makes a modification to the `boundary dev`
environment. It is otherwise identical to 0.1.6; see the entry for that version
for more details.

### Changes/Deprecations

* `boundary dev` now uses Postgres 11 by default, rather than Postgres 12.

### Bug Fixes

* server: Fix an issue with migrations affecting Postgres 11
  ([PR](https://github.com/hashicorp/boundary/pull/940))

## 0.1.6 (2021/02/12)

### Changes/Deprecations

* authentication: The `auth-methods/<id>:authenticate` action is deprecated and
  will be removed in a few releases. Instead, each auth method will define its
  own action or actions that are valid. This is necessary to support multi-step
  authentication schemes in upcoming releases. For the `password` auth method,
  the new action is `auth-methods/<id>:authenticate:login`.
* permissions: Update some errors to make them more descriptive, and disallow
  permissions in some forms where they will never take effect, preventing
  possible confusion (existing grants already saved to the database will not be
  affected as this is only filtered when grants are added/set on a role):
  * `id=<some_id>;actions=<some_actions>` where one of the actions is `create`
    or `list`. By definition this format operates only on individual resources
    so `create` and `list` will never work
  * `type=<some_type>;actions=<some_actions>` where one of the actions is _not_
    `create` or `list`. This format operates only on collections so assigning
    more actions this way will never work
* CORS: CORS is now turned on by default when running with `boundary server`
  with a `cors_allowed_origins` value of `serve://boundary`. You can disable it
  with `cors_enabled = false`, or if you want to change parameters, set
  `cors_enabled = true` and the other related configuration values.

### New and Improved

* server: When running single-server mode and `controllers` is not specified in
  the `worker` block, use `public_cluster_addr` if given
  ([PR](https://github.com/hashicorp/boundary/pull/904))
* server: `public_cluster_addr` in the `controller` block can now be specified
  as a `file://` or `env://` URL to read the value from a file or env var
  ([PR](https://github.com/hashicorp/boundary/pull/907))
* server: Add `read` action to default scope grant
  ([PR](https://github.com/hashicorp/boundary/pull/913))
* server: `public_cluster_addr` in the `controller` block can now be specified
  as a `file://` or `env://` URL to read the value from a file or env var
  ([PR](https://github.com/hashicorp/boundary/pull/907))
* sessions: Add `read:self` and `cancel:self` actions and enable them by default
  (in new project scopes) for all sessions. This allows a user to read or cancel
  any session that is associated with their user ID. `read` and `cancel` actions
  are still available that allow performing these actions on sessions that are
  associated with other users.

### Bug Fixes

* api: Fix nil pointer panic that could occur when using TLS
  ([Issue](https://github.com/hashicorp/boundary/pull/902),
  [PR](https://github.com/hashicorp/boundary/pull/901))
* server: When shutting down a controller release the shared advisory lock with
  a non-canceled context.
  ([Issue](https://github.com/hashicorp/boundary/pull/909),
  [PR](https://github.com/hashicorp/boundary/pull/918))
* targets: If a worker filter references a key that doesn't exist, treat it as a
  non-match rather than an error
  ([PR](https://github.com/hashicorp/boundary/pull/900))

## 0.1.5 (2021/01/29)

*NOTE*: This version requires a database migration via the new `boundary
database migrate` command.

### Security

* Boundary now uses Go's new execabs package for execution of binaries in
  `boundary connect`. This is for defense-in-depth rather than a specific
  issue. See the [Go blog post](https://blog.golang.org/path-security) for more
  details. ([PR](https://github.com/hashicorp/boundary/pull/873))

### Changes/Deprecations

* controller/worker: Require names to be all lowercase. This removes ambiguity
  or accidental mismatching when using upcoming filtering features.
* api/cli: Due to visibility changes on collection listing, a list will not
  include any resources if the user only has `list` as an authorized action. As
  a result `scope list`, which is used by the UI to populate the login scope
  dropdown, will be empty if the role granting the `u_anon` user `list`
  privileges is not updated to also contain a `read` action

### New and Improved

* targets: You can now specify a Boolean-expression filter against worker tags
  to control which workers are allowed to handle any given target's sessions
  ([PR](https://github.com/hashicorp/boundary/pull/862))
* api/cli: On listing/reading, return a list of actions the user is authorized
  to perform on the identified resources or their associated collections
  ([PR](https://github.com/hashicorp/boundary/pull/870))
* api/cli: Most resource types now support recursive listing, allowing listing
  to occur down a scope tree
  ([PR](https://github.com/hashicorp/boundary/pull/885))
* cli: Add a `database migrate` command which updates a database's schema to the
  version supported by the boundary binary
  ([PR](https://github.com/hashicorp/boundary/pull/872)).

### Bug Fixes

* controller/db: Correctly check if db init previously completed successfully
  when starting a controller or when running `database init`
  ([Issue](https://github.com/hashicorp/boundary/issues/805))
  ([PR](https://github.com/hashicorp/boundary/pull/842))
* cli: When `output-curl-string` is used with `update` or `add-/remove-/set-`
  commands and automatic versioning is being used (that is, no `-version` flag
  is given), it will now display the final call instead of the `GET` that
  fetches the current version
  ([Issue](https://github.com/hashicorp/boundary/issues/856))
  ([PR](https://github.com/hashicorp/boundary/pull/858))
* db: Fix panic in `database init` when controller config block is missing
  ([Issue](https://github.com/hashicorp/boundary/issues/819))
  ([PR](https://github.com/hashicorp/boundary/pull/851))

## 0.1.4 (2021/01/05)

### New and Improved

* controller: Improved error handling in iam repo
  ([PR](https://github.com/hashicorp/boundary/pull/841))
* controller: Improved error handling in db
  ([PR](https://github.com/hashicorp/boundary/pull/815))

### Bug Fixes

* servers: Fix erronious global unicast check that disallowed valid addresses
  from being assigned ([PR](https://github.com/hashicorp/boundary/pull/845))
* cli: Fix (hopefully) panic some users experience depending on their Linux
  setup when running the binary
  ([Issue](https://github.com/hashicorp/boundary/issues/830))
  ([PR](https://github.com/hashicorp/boundary/pull/846))

## 0.1.3 (2020/12/18)

### Changes/Deprecations

* controller: Switch the session connection limit for dev mode and the initial
  target when doing database initialization to `-1`. This makes it easier for
  people to start understanding Boundary while not hitting issues related to
  some programs/protocols needing multiple connections as they may not be easy
  for new users to understand.
  ([PR](https://github.com/hashicorp/boundary/pull/814))

### New and Improved

* controller, worker, cli: When the client quits before the session time is
  over, but in a manner where the TOFU token will be locked, attempt canceling
  the session rather than leaving it open to time out
  ([PR](https://github.com/hashicorp/boundary/pull/831))
* controller: Improved error handling in hosts, host catalog and host set
  ([PR](https://github.com/hashicorp/boundary/pull/786))
* controller: Relax account login name constraints to allow dash as valid
  character ([Issue](https://github.com/hashicorp/boundary/issues/759))
  ([PR](https://github.com/hashicorp/boundary/pull/806))
* cli/connect/http: Pass endpoint address through to allow setting TLS server
  name directly in most cases
  ([PR](https://github.com/hashicorp/boundary/pull/811))
* cli/connect/kube: New `kube` subcommand for `boundary connect` that makes it
  easy to route `kubectl` commands through Boundary, including when using
  `kubectl proxy` ([PR](https://github.com/hashicorp/boundary/pull/816))
* cli/server: Add some extra checks around valid/invalid combinations of
  addresses to avoid hard-to-understand runtime issues
  ([PR](https://github.com/hashicorp/boundary/pull/838))

### Bug Fixes

* cli: Ensure errors print to stderr when token is not found
  ([Issue](https://github.com/hashicorp/boundary/issues/791))
  ([PR](https://github.com/hashicorp/boundary/pull/799))
* controller: Fix grant IDs being lowercased when being read back (and when
  being used for permission evaluation)
  ([Issue](https://github.com/hashicorp/boundary/issues/794))
  ([PR](https://github.com/hashicorp/boundary/pull/839))

## 0.1.2 (2020/11/17)

### New and Improved

* docker: Official Docker image for `hashicorp/boundary`
  ([PR](https://github.com/hashicorp/boundary/pull/755))
* controller: Add ability to set public address for cluster purposes
  ([Issue](https://github.com/hashicorp/boundary/pull/758))
  ([PR](https://github.com/hashicorp/boundary/pull/761))
* ui: Improve scope awareness and navigation, including IAM for global scope
  ([PR](https://github.com/hashicorp/boundary-ui/pull/355))
* ui: Add dark mode toggle
  ([Issue](https://github.com/hashicorp/boundary/issues/719))
  ([PR](https://github.com/hashicorp/boundary-ui/pull/358))
* ui: Add scope grants to roles
  ([PR](https://github.com/hashicorp/boundary-ui/pull/357))
* ui: Add IAM resources to global scope
  ([PR](https://github.com/hashicorp/boundary-ui/pull/351))

### Bug Fixes

* controller, worker: Fix IPv4-only check so `0.0.0.0` specified without a port
  only listens on IPv4
  ([PR](https://github.com/hashicorp/boundary/pull/752))
* ui: Fix grant string corruption on updates
  ([Issue](https://github.com/hashicorp/boundary/issues/757))
  ([PR](https://github.com/hashicorp/boundary-ui/pull/356))
* controller, cli: Fix mutual exclusivity bug with using -authz-token on `boundary connect`
  ([PR](https://github.com/hashicorp/boundary/pull/787))

## 0.1.1 (2020/10/22)

### Changes/Deprecations

Note: in addition to changes marked below in this section, be aware that
currently names of resources are case-sensitive, but in a future update they
will become case-preserving but case-insensitive for comparisons (e.g. if using
them to access targets).

* cli: There are two changes to token storage handling:
  * Specifying `none` for the `-token-name` parameter has been deprecated in
    favor of specifying `none` for the new `-keyring-type` parameter.
  * [`pass`](https://www.passwordstore.org/) is now the default keyring type on
    non-Windows/non-macOS platforms. See the [CLI docs
    page](https://www.developer.hashicorp.com/boundary/docs/commands) for more
    information.

### New and Improved

* cli: New `-keyring-type` option and `pass` keyring type for token storage
  ([Issue](https://github.com/hashicorp/boundary/issues/697))
  ([PR](https://github.com/hashicorp/boundary/issues/731))
* connect: Allow using `-target-name` in conjunction with either
  `-target-scope-id` or `-target-scope-name` to connect to targets, rather than
  the target's ID
  ([PR](https://github.com/hashicorp/boundary/pull/737))
* controller: Allow API/Cluster listeners to be Unix domain sockets
  ([Issue](https://github.com/hashicorp/boundary/pull/699))
  ([PR](https://github.com/hashicorp/boundary/pull/705))
* ui: Allow creating and assigning a host to a host set directly from the host
  set view
  ([Issue](https://github.com/hashicorp/boundary/issues/710))
  ([PR](https://github.com/hashicorp/boundary-ui/pull/350))

### Bug Fixes

* cli: Fix database init when locale isn't English
  ([Issue](https://github.com/hashicorp/boundary/issues/729))
  ([PR](https://github.com/hashicorp/boundary/pull/736))
* cli: Fix hyphenation in help output for resources with compound names
  ([Issue](https://github.com/hashicorp/boundary/issues/686))
  ([PR](https://github.com/hashicorp/boundary/pull/689))
* controller: Allow connecting to Postgres when using remote Docker in dev mode
  ([Issue](https://github.com/hashicorp/boundary/issues/720)
  ([PR](https://github.com/hashicorp/boundary/pull/732))
* controller, worker: Fix listening on IPv6 addresses
  ([Issue](https://github.com/hashicorp/boundary/issues/701))
  ([PR](https://github.com/hashicorp/boundary/pull/703))
* worker: Fix setting controller address for worker in dev mode
  ([Issue](https://github.com/hashicorp/boundary/issues/727))
  ([PR](https://github.com/hashicorp/boundary/pull/705))

## 0.1.0 (2020/10/14)

v0.1.0 is the first release of Boundary. As a result there are no changes,
improvements, or bugfixes from past versions.
