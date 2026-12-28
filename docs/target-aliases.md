# Target aliases

A target alias is a name you choose, such as `prod-db`, that stands for one
target. You can give it where a `hadd targets` command or `hadd connect` takes a
target id. Ids keep working everywhere. An alias adds no permission: the request
is authorized against the target it points to.

## Business case

Target ids such as `ttcp_1234567890` are hard to remember, easy to mistype and
change when a target is recreated. Teams work around that by pasting ids into
wikis and shell scripts, which go stale. Engineers and on-call responders benefit
from a name they can type from memory. Platform teams benefit because they can
move a name to a replacement target without asking anyone to change a script.
Security teams benefit because the name carries no access of its own: who may
use the target is still decided by grants on the target.

## What an organisation uses it for

1. **On call.** A responder runs `hadd connect prod-db` during an incident
   without looking up an id, and reaches the database sooner.
2. **Replacing a server.** A platform engineer creates the new target and
   repoints the alias. Scripts that use the alias reach the new target.
3. **Scripts and CI jobs.** A small team writes `billing-db` into a job instead
   of an id, so the script reads clearly in review.
4. **Planned names.** A large organisation reserves names with no destination
   when it lays out its naming scheme, and links them as systems go live.
5. **Taking a system out of use.** An operator removes the destination from the
   alias during maintenance. Requests by name are refused until it is set again.

## Examples

### Create

```shell-session
$ hadd aliases create target -value prod-db -destination-id ttcp_1234567890 -name prod-db

Alias information:
  Destination ID:      ttcp_1234567890
  ID:                  alt_1234567890
  Name:                prod-db
  Type:                target
  Value:               prod-db
  Version:             1
```

(Timestamps, scope and authorized actions are left out of the output on this
page.) Aliases live in the `global` scope, which is the default. `-description`
is optional. An alias can be created without a destination:

```shell-session
$ hadd aliases create target -value spare
```

`-authorize-session-host-id <host id>` stores a host to use when a session is
authorized through the alias. It applies to a target that has that host in its
host sets.

```shell-session
$ hadd aliases create target -value web-1 -destination-id ttcp_1234567890 \
    -authorize-session-host-id hst_1234567890
```

### List, read, update and delete

```shell-session
$ hadd aliases list
$ hadd aliases read -id alt_1234567890
$ hadd aliases update target -id alt_1234567890 -destination-id ttcp_0987654321
$ hadd aliases update target -id alt_1234567890 -destination-id null   # unlink
$ hadd aliases update target -id alt_1234567890 -value prod-db-old
$ hadd aliases delete -id alt_1234567890
The delete operation completed successfully.
```

`update` reads the current version itself unless you pass `-version`.

### Use an alias

Give the alias as the first argument, before any flag. The alias takes the place
of the target id, so do not combine it with `-id`, `-name` or a scope flag:

```shell-session
$ hadd targets read prod-db
$ hadd targets update tcp prod-db -description "primary database"
$ hadd targets authorize-session prod-db
$ hadd targets add-host-sources prod-db -host-source hsst_1234567890
$ hadd targets set-host-sources prod-db -host-source hsst_1234567890
$ hadd targets remove-host-sources prod-db -host-source hsst_1234567890
$ hadd targets add-credential-sources prod-db -brokered-credential-source clvlt_1234567890
$ hadd targets set-credential-sources prod-db -brokered-credential-source clvlt_1234567890
$ hadd targets remove-credential-sources prod-db -brokered-credential-source clvlt_1234567890
$ hadd targets delete prod-db
$ hadd connect prod-db
$ hadd connect ssh prod-db
$ hadd connect postgres prod-db
```

The other `hadd connect` subcommands (`cassandra`, `http`, `kube`, `mongo`,
`mysql`, `rdp`, `redis`) take the alias the same way. `targets update` takes the
subtype of the target first (`tcp`, `ssh`, `rdp` or `kubernetes`).

In the API, put the alias in place of the target id in the path, for example
`GET /v1/targets/prod-db` and `POST /v1/targets/prod-db:authorize-session`.

### Walk-through: replace a database without changing scripts

1. `hadd aliases create target -value billing-db -destination-id ttcp_1234567890`
   shows `Destination ID: ttcp_1234567890`.
2. The job runs `hadd connect postgres billing-db` and reaches the old target.
3. Create the new target, then run
   `hadd aliases update target -id <alias id> -destination-id <new target id>`.
   The output shows the new destination and `Version: 2`.
4. The next run of the same job reaches the new target.

The same three commands cover the other uses: create a name, connect with it,
and update or remove its destination.

### Refusals

| Request | Answer |
| --- | --- |
| `hadd targets read <unknown alias>` | `NotFound`, `Resource not found.` (404) |
| `hadd targets read <alias with no destination>` | `NotFound`, `Resource not found.` (404) |
| A second alias with a value already in use | `Invalid request.  Request attempted to make second resource with the same field value that must be unique.` (400) |
| A value such as `prod_db` | `alias value "prod_db" contains invalid characters` |

With `-scope-id` or `-scope-name`, `authorize-session` treats the value as a
target name in that scope, not as an alias.

## Which commands take an alias

| Command | Alias | How |
|---|---|---|
| `hadd connect` and its subcommands (`connect ssh`, `connect postgres`, ...) | yes | first argument, in place of `-target-id` |
| `hadd targets read`, `update`, `delete` | yes | first argument, in place of `-id` |
| `hadd targets add-host-sources`, `set-host-sources`, `remove-host-sources` | yes | first argument, in place of `-id` |
| `hadd targets add-credential-sources`, `set-credential-sources`, `remove-credential-sources` | yes | first argument, in place of `-id` |
| `hadd targets authorize-session` | yes | first argument, in place of `-id` |
| `hadd access-requests create -target` | yes | the CLI resolves it to the target id and sends only the id, see [access requests](access-requests.md) |
| `hadd aliases create target`, `hadd aliases update target` | no | `-destination-id` takes a target id |
| Grant strings, in `hadd roles add-grants` and `hadd access-requests create -grant` | no | `ids=` takes ids only |

Both forms of one command:

```shell-session
$ hadd targets read -id ttcp_1234567890
$ hadd targets read prod-db
```

Both act on the same target and need the same grants. Grant strings never take
an alias, because a grant must keep naming the same target after an alias is
pointed somewhere else.

A runbook's target selector holds target ids too. An alias written there is not
resolved, so give the target id.

## In the admin UI and desktop client

### Admin UI

* The target list of a project has an **Aliases** column, and its search box
  also matches alias values: type `prod-db` to find the target it points to.
  The column and the alias matches need permission to list aliases in the
  `global` scope.
* A target's page lists its aliases. **Add an alias** creates another one for
  that target, and choosing an alias opens it so you can edit it, **Clear** its
  destination or delete it. Each action needs the matching grant on the alias.
* The **Aliases** page of the `global` scope lists every alias with the target it
  points to, and creates, edits and deletes them.

### Desktop client

* The target list has an **Aliases** column, and a target's page lists its
  aliases with a button to copy each one.
* The search box of the target list also matches alias values. The box is shown
  only while the client's cache daemon is running.

## Configuration reference

| Field | CLI flag | Default | Limits | Example |
| --- | --- | --- | --- | --- |
| value | `-value` | required | dot separated labels of letters, digits and `-` (at most 63 each, not starting or ending with `-`), shorter than 254 characters; unique; the last label is not all digits | `prod-db.example` |
| destination | `-destination-id` | none | a target id | `ttcp_1234567890` |
| name | `-name` | none | | `prod-db` |
| description | `-description` | none | | `primary database` |
| host | `-authorize-session-host-id` | none | a host id | `hst_1234567890` |
| scope | `-scope-id` (create, list) | `global` | aliases live in `global` | `global` |

## Security and audit

* Managing aliases needs grants on the `alias` type in the `global` scope, for
  example `ids=*;type=alias;actions=create,read,list,update,delete`.
* Using an alias needs the same grants on the target as using its id, for
  example `ids=ttcp_1234567890;actions=authorize-session`. A grant on the alias
  gives no access to the target.
* The controller swaps the alias for the target id before it authorizes the
  request.
* The audit event of an API request made with an alias holds the target id in
  the request details, and the fields `alias_id` and `alias_value` for the alias
  that was used.
* Alias values are visible in requests and in the alias list. Do not put secrets
  or sensitive information in them.

## Limits

* The alias must be the first argument of the command.
* A value containing `_` is never treated as an alias, since ids contain it.
* One alias points to at most one target.
