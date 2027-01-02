# Runbooks

A runbook definition is a named, scoped pointer to one script in your source
repository: the full commit SHA, the path of the script inside that commit and
the interpreter. You manage definitions with the `hadd` CLI, the HTTP API or
the Go SDK. Every action needs an explicit `runbook` grant and every write is
audited. The controller stores the reference and the script hash, never the
script text.

## Business case

Operational scripts tend to live in wikis, chat threads and personal folders.
Nobody can say which version is the approved one, who may change the list, or
when it changed. That slows down incident response and makes review by
security, compliance or audit teams guesswork.

A catalogue of pinned definitions gives platform and SRE teams one list of
operational scripts per scope. Each entry names an exact commit, so a later
push to a branch or a moved tag does not change what the entry points at.
Administrators decide who may see or change the list, and auditors get an event
for every create, update and delete. It supports change-management and access
control reviews; it does not by itself make an organisation compliant with any
standard.

## What an organisation uses it for

1. **A small team's restart script.** A developer records the script that
   restarts a service at a reviewed commit. Colleagues with read access find
   the same commit and path during an outage instead of searching chat.
2. **Platform catalogue per project.** A platform team creates definitions in
   each project scope and grants read access to that project's engineers. Each
   project sees its own scripts.
3. **Reviewed change of version.** After a pull request merges, an operator
   moves a definition to the new commit with `update`. The version number
   increases and the audit event records who did it.
4. **Incident review.** A responder reads the definition to find the exact
   commit and path, then reviews that file in the source repository.
5. **Audit of the catalogue.** An auditor with `list` and `read` grants lists a
   scope and compares the commits with approved pull requests.
6. **Retiring a script.** A maintainer deletes the definition of an obsolete
   procedure so it no longer appears in the list.

## Grants

Runbooks are opt-in. A wildcard type grant (`type=*`) never covers them.

| Action | Grant string |
|---|---|
| create, list | `type=runbook;actions=create,list` |
| read, update, delete | `ids=*;type=runbook;actions=read,update,delete` |

```
hadd roles add-grants -id r_1234567890 \
  -grant 'type=runbook;actions=create,list' \
  -grant 'ids=*;type=runbook;actions=read,update,delete'
```

`list` returns only the definitions the caller may also `read`.

## Examples

All ids, commit SHAs and names below are made up.

### Create

```
hadd runbooks create -scope-id p_1234567890 -name restart-service \
  -description "Restart the example service" -interpreter sh \
  -commit-sha 0123456789abcdef0123456789abcdef01234567 \
  -script-path scripts/restart.sh
```

```
Runbook information:
  Commit SHA:   0123456789abcdef0123456789abcdef01234567
  Description:  Restart the example service
  ID:           rb_1234567890
  Interpreter:  sh
  Name:         restart-service
  Scope ID:     p_1234567890
  Script Path:  scripts/restart.sh
  Version:      1
```

`-name`, `-interpreter`, `-commit-sha` and `-script-path` are all needed. The
scope can also come from `HADD_SCOPE_ID`. Add `-format json` for JSON output.

### Read and list

```
hadd runbooks read -id rb_1234567890
hadd runbooks list -scope-id p_1234567890
hadd runbooks list -scope-id p_1234567890 -format json
```

`read` prints the same fields as `create`. `list` shows one scope (default
`global`). There is no recursive or paginated listing.
`-filter` narrows the result, for example
`-filter '"/item/name" == "restart-service"'`; an expression that cannot be
parsed is refused with `invalid filter`.

For a definition that has parameters or a target selector,
`read` also shows them:

```
  Parameters:
    SERVICE: enum, required, one of "api" "web"
    LINES: int, default "10", 1 to 100

  Target Selector:
    Target IDs: ttcp_1234567890
```

### Update

`update` takes the id and the version you are replacing. Flags you leave out
keep their current value.

```
# move to a new commit
hadd runbooks update -id rb_1234567890 -version 1 \
  -commit-sha 89abcdef0123456789abcdef0123456789abcdef

# change the script path only
hadd runbooks update -id rb_1234567890 -version 2 -script-path scripts/restart-v2.sh

# rename and re-describe
hadd runbooks update -id rb_1234567890 -version 3 -name restart-api \
  -description "Restart the example API"
```

Each success prints the definition with the next version.
`-interpreter` can also be passed; `sh` is the only accepted value.

### Delete

```
hadd runbooks delete -id rb_1234567890
```

```
The delete operation completed successfully.
```

### HTTP API

```
curl -H "Authorization: Bearer <token>" -X POST https://hadd.example.com/v1/runbooks \
  -d '{"scope_id":"p_1234567890","name":"restart-service","interpreter":"sh",
       "commit_sha":"0123456789abcdef0123456789abcdef01234567",
       "script_path":"scripts/restart.sh"}'
curl -H "Authorization: Bearer <token>" "https://hadd.example.com/v1/runbooks?scope_id=p_1234567890"
curl -H "Authorization: Bearer <token>" https://hadd.example.com/v1/runbooks/rb_1234567890
curl -H "Authorization: Bearer <token>" -X PATCH https://hadd.example.com/v1/runbooks/rb_1234567890 \
  -d '{"name":"restart-api","interpreter":"sh",
       "commit_sha":"0123456789abcdef0123456789abcdef01234567",
       "script_path":"scripts/restart.sh","version":1}'
curl -H "Authorization: Bearer <token>" -X DELETE https://hadd.example.com/v1/runbooks/rb_1234567890
```

A `PATCH` replaces the whole definition, so send every field. A partial update is
refused with `partial updates are not supported; send the whole definition, which
replaces the stored one`: the body, or an `update_mask`, must include `name`,
`interpreter`, `commit_sha` and `script_path`. An optional field you leave out,
such as `description`, is cleared.

### Go SDK

```go
rc := runbooks.NewClient(client) // github.com/paktek123/hadd/api/runbooks
created, err := rc.Create(ctx, &runbooks.Runbook{
	ScopeId: "p_1234567890", Name: "restart-service", Interpreter: "sh",
	CommitSha:  "0123456789abcdef0123456789abcdef01234567",
	ScriptPath: "scripts/restart.sh",
})
if err != nil {
	return err
}
id := created.GetItem().Id

_, err = rc.Read(ctx, id)
_, err = rc.List(ctx, "p_1234567890")
next := *created.GetItem()
next.ScriptPath = "scripts/restart-v2.sh"
_, err = rc.Update(ctx, id, &next) // next.Version must be the version replaced
_, err = rc.Delete(ctx, id)
```

Check `err` after each call. `Create` and `Update` send the scope, name,
description, interpreter, commit SHA, script path, version, parameters and
target selector.

Parameters and a target selector are set the same way. An
update replaces the whole definition, so send every field you want to keep:

```go
_, err = rc.Create(ctx, &runbooks.Runbook{
	ScopeId:     "p_1234567890",
	Name:        "restart-service",
	Interpreter: "sh",
	CommitSha:   "0123456789abcdef0123456789abcdef01234567",
	ScriptPath:  "scripts/restart.sh",
	Parameters: []*runbooks.RunbookParameter{
		{Name: "SERVICE", Type: "enum", Required: true, AllowedValues: []string{"api", "web"}},
		{Name: "LINES", Type: "int", Min: 0, Max: 100, Default: "10", HasDefault: true},
	},
	Selector: &runbooks.RunbookTargetSelector{TargetIds: []string{"ttcp_1234567890"}},
})
```

## Walk-throughs

**Record a restart script (use cases 1 and 2).**
1. Add the two grants above to the team's role. Result: the role lists them.
2. Run `create` with the reviewed commit. Result: `Version: 1`.
3. A colleague runs `list -scope-id p_1234567890`. Result: the entry appears.

**Move to a reviewed commit (use case 3).**
1. `read -id rb_1234567890`. Result: note the `Version`.
2. `update -id rb_1234567890 -version 1 -commit-sha <new sha>`. Result: `Version: 2`.
3. Repeat step 2 with `-version 1`. Result: refused with `conflict`.

**Incident review (use case 4).**
1. `list -scope-id p_1234567890 -format json`. Result: ids, names and pins.
2. `read -id rb_1234567890`. Result: `Commit SHA` and `Script Path`.
3. Open that file at that commit in your source repository.

**Audit the catalogue (use case 5).**
1. Grant the auditor `type=runbook;actions=list` and `ids=*;type=runbook;actions=read`.
2. `list` each scope. Result: every definition with its commit.
3. Compare the commits with approved pull requests.

**Retire a script (use case 6).**
1. `delete -id rb_1234567890`. Result: the success line above.
2. `read -id rb_1234567890`. Result: `forbidden`.

## Verifying the script

A definition is unverified until the controller has fetched its script. Name a
repository from the controller configuration and every create and update
fetches the pinned commit, checks the script (parameter use and lint) and
records its SHA-256:

```hcl
runbook_repository "ops-scripts" {
  url      = "https://git.example.com/ops/scripts.git"
  ref      = "refs/heads/main"
  scopes   = ["p_1234567890"]
  username = "runbook-reader"
  password = "env://RUNBOOK_GIT_TOKEN"
  # allow_cidrs = ["10.20.0.0/16"]  # only for a repository on a private address
}
```

```
hadd runbooks create -scope-id p_1234567890 -name restart-service -interpreter sh \
  -repository ops-scripts -commit-sha 0123456789abcdef0123456789abcdef01234567 \
  -script-path scripts/restart.sh
```

- `scopes` lists the only scopes whose runbooks may name the repository. It is
  required, and child scopes are not included. Anyone who may create or update
  runbooks in a listed scope can learn whether a commit and path exist in the
  repository and whether the script passes the checks.
- `ref` is required: the full name of a branch (`refs/heads/...`) or tag
  (`refs/tags/...`). The pinned commit has to be in its history. A server can
  serve commits that were never merged, such as those of a fork, under the
  repository's own URL. Protect the ref so that only reviewed commits reach it.
  To check, the controller downloads the ref's history without files, so the
  server has to allow partial clone filters (GitHub and GitLab do; for your own
  server set `uploadpack.allowFilter`). A very long history that passes the
  download limit is refused.
- The URL must be `https`, with a certificate the system trusts. The password
  is an `env://` or `file://` reference, read at each fetch. Private addresses
  are refused unless `allow_cidrs` lists them.
- If the fetch or a check fails, nothing is stored. The error does not quote the
  script.
- An update without a repository (`-repository ""`) leaves the definition
  unverified.

## Running a runbook

A verified runbook runs over one of your own `ssh` sessions, after another user
approves it. The CLI, the SDK and the HTTP API do this; the web UI asks for,
lists, reads and decides runs, but does not start one.

Both actions have to be named in a grant. `actions=*` and `type=*` do not
include them.

| Who | Grant string |
|---|---|
| asks for a run | `ids=*;type=runbook;actions=execute` |
| approves or refuses it | `ids=*;type=runbook;actions=approve` |

The requester also needs `authorize-session` on the target.

1. Authorize a session and keep its `session_id` and authorization token. Do
   not connect yet.

   ```
   hadd targets authorize-session -id tssh_1234567890
   ```

2. Ask for the run, with one `-param` for each parameter. `-ttl` is how long
   the request lasts, waiting and approved together: one hour by default, seven
   days at most.

   ```
   hadd runbooks run -id rb_1234567890 -session-id s_1234567890 -param SERVICE=api
   ```

   The answer holds the run id. The values are on the command line, so your
   shell history keeps them, and approvers see them. Do not pass secrets.

3. The approver finds the run, reads it and approves it. `read-run` shows the
   commit, the script path and hash, the target and each value beside its
   default, once for each user. Approving needs that read. `deny-run` refuses
   the run.

   ```
   hadd runbooks list-runs -scope-id p_1234567890
   hadd runbooks read-run -id rbap_1234567890
   hadd runbooks approve-run -id rbap_1234567890
   ```

4. The requester connects with the session's token and sends the command
   `hadd-runbook-run`, without a terminal:

   ```
   hadd connect ssh -authz-token <authorization-token> -remote-command hadd-runbook-run
   ```

Over HTTP the same calls are `POST /v1/runbooks/{id}:execute` with
`{"session_id":…,"parameters":{…},"ttl_seconds":…}`,
`GET /v1/runbooks/runs?scope_id=…`, `POST /v1/runbooks/runs/{id}:read` with
`{}` and `POST /v1/runbooks/runs/{id}:approve` with `{"approve":true}` or
`{"approve":false}`. In the Go SDK they are `RequestRun`, `ListRuns`,
`ReadRun` and `DecideRun` of `api/runbooks`.

A session with a run gets that run or nothing: a connection is refused before
approval, after the run has happened, and when the definition, script, values or
target have changed since. Also:

- The target needs a host key policy or an injected credential.
- The target's `sshd` must accept the parameters (`AcceptEnv RB_*`).
- A target that requires a moderator cannot run runbooks.
- Audit events must be on. Requests, reads, decisions, starts and refusals are
  recorded from `controller.runbookRunAudit`, with ids and parameter names and
  no values.
- When the run's connection ends, the worker reports how it ended and a
  `runbook.run_finished` event is recorded with `outcome=success` (exit status
  0), `failure` (another status, or a signal), `unknown` (the script was sent to
  the target and no status came back, so it may still be running) or `not_run`
  (the script never ran: for example the command sent was not
  `hadd-runbook-run`). The exit status itself and the output are not in the
  event. A worker that stops during a run, cannot reach the controller, or runs
  an older version reports nothing, so a start without a finish means the
  outcome is not known. Run `hadd database migrate` when you upgrade.

### In the web UI

A project's **Runbook Runs** page lists its runs. For a pending run that is not
your own, **View** shows the script's commit, path and hash and each value
beside its default, and offers **Approve** and **Deny**. Values are shown as
quoted strings, with characters outside printable ASCII written as `\u{…}`.
The server shows them once to each user, so decide before you leave the page.

A runbook's page has a **Request a run** form for a user with
`runbooks:execute`. The web UI cannot start a run.

- Each parameter starts at its default and is checked before anything is sent.
  The server checks every value again.
- **Session ID**: a session you authorized yourself. With it the run can be
  started with the command in step 4. Left empty, the page authorizes a session
  on the chosen `ssh` target that the runbook applies to (this needs
  `authorize-session` on it). It keeps only the session id: the authorization
  token is not shown or stored, so a run on such a session cannot be started.
  If the session is authorized and the request then fails, the session is left
  unused and cannot be used for a run either.
- **Minutes the request lasts**: 60 by default, 10080 (seven days) at most.

For example, for the runbook of step 2:

1. Run `hadd targets authorize-session -id tssh_1234567890` and keep the
   session id and token.
2. On the runbook's page enter `api` for `SERVICE`, put the session id in
   **Session ID** and press **Request a run**. The page shows the run id,
   `Waiting for approval` and a link to **Runbook Runs**.
3. Another user approves it on **Runbook Runs**.
4. Start it with
   `hadd connect ssh -authz-token <authorization-token> -remote-command hadd-runbook-run`.

A value that does not fit is refused on the page, for example
`The value does not match the declared pattern.` or
`Enter whole minutes from 1 to 10080.` If authorizing fails the page says
`A session could not be authorized on the target.`

The API and SDK return `authorized_actions` on a runbook: which of `read`,
`update`, `delete`, `execute` and `approve` you may perform on it.

## Refusals

| Situation | What you see |
|---|---|
| `create` without a scope | `Scope ID must be passed in via -scope-id or HADD_SCOPE_ID` |
| `update` without `-id` | `ID must be passed in via -id` |
| `update` without `-version` | `-version is required for update and must be the version being replaced` |
| Branch, tag, short, uppercase or 64-character commit | `commit_sha must be a full-length lowercase hex commit SHA` |
| Empty script path | `script_path is required` |
| Interpreter other than `sh`, or an invalid name or path | `invalid request` |
| Duplicate name in a scope, or stale `-version` | `conflict` |
| Missing grant, or an id that does not exist | `forbidden` (the two look the same) |
| Recursive list (API `recursive=true`) | `a single scope id is required`. The CLI has no `-recursive` flag: `flag provided but not defined: -recursive` |

The CLI and SDK prefix some of these with their own context text.

## Configuration reference

There are no controller configuration keys. The controller registers the API
at startup using its database and KMS.

| Field | Required | Limits | Example |
|---|---|---|---|
| `scope_id` | yes (create) | existing scope | `p_1234567890` |
| `name` | yes | 1 to 64 bytes, printable, unique in the scope | `restart-service` |
| `description` | no | up to 4096 bytes | `Restart the example service` |
| `interpreter` | yes | `sh` | `sh` |
| `commit_sha` | yes | 40 lowercase hex characters | `0123456789abcdef0123456789abcdef01234567` |
| `script_path` | yes | up to 512 bytes, relative, no `.`, `..`, backslash, `.git` or `hooks` element | `scripts/restart.sh` |
| `version` | yes (update) | the stored version | `1` |

## Security and audit

- Each call checks the caller's grants. A missing definition and a forbidden
  one give the same answer, so ids cannot be probed.
- Script bodies are not accepted, stored or returned.
- Each create, update and delete writes an audit event before the change, from
  `controller.runbookAudit`. Its operation field holds `runbook.create`,
  `runbook.update` or `runbook.delete` with `runbook_id`, `scope_id`,
  `principal_id`, `version` (the version the change produces; for a delete, the
  stored one) and `at`; a pin-only create or update also records `commit_sha`
  and, if the runbook has parameters, `param_names`. Runbook names,
  descriptions, paths and parameter values are not written.
- If the audit event cannot be written the change is refused and nothing is
  stored. A change that fails after its event (for example a stale version)
  leaves an event for a change that did not happen.
- If the runbook service cannot be built at startup, the API is not registered
  and the event `runbook API not registered` is written with a fixed reason.

## Limits

- Without `-repository`, a definition is a reference only: the script is not
  fetched or checked and there is no script hash.
- The web UI cannot start a run.
- The CLI has no flags to set parameters or a target selector. `update` sends
  back the ones the runbook already has, unchanged. To set or change them, use
  the SDK or the API.
