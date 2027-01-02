# Watch and moderate live sessions

`hadd sessions watch` shows the terminal output of another user's live session.
`hadd sessions moderate` does the same for a moderator, who may also end the
session.

> Only [recorded `ssh` sessions](ssh-session-recording.md) can be watched or
> moderated; the controller refuses both commands for every other session.

## Business case

An organisation that lets people into production wants a second pair of eyes on
some of that work, while it happens and not only afterwards: a change under
four-eyes rules, a vendor on a live system, or an incident where a colleague
follows along. Security and compliance teams get a control that a second person
can see the work; platform teams can help a colleague without sharing a screen.

## What an organisation uses it for

1. **Four-eyes change.** An operator changes a production system. A second
   engineer watches the session in the browser and can ask them to stop before a
   mistake spreads.
2. **Vendor access.** A support vendor works on a live host. The system owner
   watches with `hadd sessions watch` for the whole visit.
3. **Incident.** During an outage the incident lead opens the responder's session
   from the sessions page and follows it without interrupting.
4. **Onboarding.** A new team member does their first production task while a
   mentor watches.
5. **Required moderator.** A small team sets its payment host to require a
   moderator, so that nothing runs there unless a second person is watching.
6. **Suspicious activity.** An administrator with `moderate` sees something wrong
   and cancels the session with `hadd sessions cancel`.

## Grants

| Grant action on `session` | Allows |
|---|---|
| `observe` | Watch a live session of another user. |
| `moderate` | Watch it as its moderator, and cancel it. |

A grant with `actions=*` on sessions includes both. Nobody watches or moderates
their own session this way, and `read`, `list` and `cancel` allow neither.

`hadd sessions cancel` reads the session before it cancels it, so give a
moderator `read` as well:

```shell
hadd roles add-grants -id r_1234567890 \
  -grant "ids=*;type=session;actions=read,moderate"
```

## Commands

```shell
hadd sessions watch -id s_1234567890
hadd sessions moderate -id s_1234567890

# A moderator ends the session.
hadd sessions cancel -id s_1234567890
```

Both commands take the session in `-id`. The API behind them is
`POST /v1/sessions/<id>:observe` and `POST /v1/sessions/<id>:moderate`. When the
controller refuses, the message names the reason, for example
`The session can not be observed: session_not_recorded.` The other reasons are
`not_granted`, `own_session`, `session_not_live` and `masking_not_guaranteed`.

In the web UI, the sessions page of a project offers **Watch** on a live `ssh`
session of another user that you may watch or moderate. It shows the command to
copy. With the `observe` grant it also links to **Watch in the browser**, which
needs a [browser listener](#browser-listener) on the worker.

Press Ctrl+C to stop watching. That does not end the session. A moderator cannot
type into it.

## What the watched user sees

A notice in their terminal before any output reaches a watcher. It does not say
who is watching. Observers and moderators are recorded in the audit events, and
watching is refused when audit events are disabled.

## What the watcher sees

The output of a shell, or of a command run with a terminal. File transfers, other
commands run without a terminal and forwarded connections are not shown.

The watched user writes that output, so only text, colors, cursor movement and
screen editing reach your terminal. It is not a tamper-proof record: the watched
user can overwrite or hide text on the screen.

## Network

The command connects to the worker that serves the session, not only to the
controller, and trusts only the certificate of the session there. That worker
must be reachable from where you run it.

## Browser listener

A worker can have a second listener on which web browsers watch sessions. It is
off unless configured.

```hcl
worker {
  # ...
  browser_observer {
    listen_address  = "0.0.0.0:9203"
    public_address  = "worker.example.com:9203"
    tls_cert_file   = "/etc/hadd/browser.crt"
    tls_key_file    = "/etc/hadd/browser.key"
    allowed_origins = ["https://hadd.example.com"]
  }
}
```

All five settings are required, and the worker does not start without them.

| Setting | Meaning |
| --- | --- |
| `listen_address` | Where the worker listens. |
| `public_address` | The host and port that browsers use. `:observe` returns it in `web_addresses`. |
| `tls_cert_file`, `tls_key_file` | A certificate that browsers trust, and its key. Restart the worker to replace them. |
| `allowed_origins` | The `https` origins of the web UI. A request from another origin, or with none, is refused. |

The listener serves only `/v1/observe/<session id>` and proxies nothing. It
watches only: a moderator token is refused. Connections that are not attached yet
are limited, and the same audit events, notice to the user, output filter and
masking apply as for `hadd sessions watch`.

For the web UI to connect, add `wss://<public_address>` to `connect-src` of its
`Content-Security-Policy` with `custom_ui_response_headers` on the API listener
of the controller. The controller does not add it.

Upgrade the controllers before the workers. Run the database migration first.

### Watch in the browser

1. On the sessions page of a project, choose **Watch** on a live `ssh` session,
   then **Watch in the browser**.
2. The page asks the controller for an observation token (`:observe`) and
   connects to a worker in `web_addresses`, trying each in turn.
3. It shows "You are watching this session." and then the terminal output, from
   that moment on. It is read only, and the watched user has been told.
4. When watching ends, the page says why, for example "The session ended." or
   "Your grant to watch this session was removed." It does not reconnect by
   itself, and leaving the page closes the connection.

The page cannot moderate. It says what is wrong in these cases:

- No worker that serves the session has a browser listener: the page shows the
  `hadd sessions watch` command instead.
- No worker can be reached from the browser: check the network, the worker
  certificate and the `connect-src` policy.
- The controller refuses, for example for a session that is not recorded: the
  page shows "The session can not be watched." and the controller's message.

The token stays in the memory of the page. It is not stored in the browser, put
in a URL or shown.

## Moderated sessions

An `ssh` target that [records sessions](ssh-session-recording.md) can require a
moderator. Enable recording first, then require the moderator:

```shell
hadd targets update ssh -id tssh_1234567890 -require-moderator true
```

In the web UI, the switch is in the Session Recording settings of the target.

A new target can not require one, and recording can not be turned off while the
requirement is set. The setting applies to sessions authorized after it is
changed. Set it to `false` to remove it.

A session that requires a moderator carries nothing unless one is watching.

- The user's connection waits until a moderator attaches, the user gives up, or
  the session is canceled or expires. No more than 8 connections of a session
  wait at once.
- When the last moderator leaves, the user's connections end.
- A moderator who is more than 5 seconds behind the session, for example on a
  slow link or with a paused terminal, is dropped and no longer counts.
- Only what the moderator is shown is carried: a shell, or a command run with a
  terminal. Commands without a terminal, file transfers, forwarding and
  environment variables are refused.
- Only ssh sessions the worker terminates can be moderated. A session of another
  kind that requires a moderator is refused, as is one that runs a runbook.

A moderator sees what the terminal shows. What the user types while the terminal
does not echo it, such as a password, is not shown.

## Configuration reference

| Key | Type | Default | Limits | Example |
|---|---|---|---|---|
| `worker.browser_observer.listen_address` | string | none | required in the block | `"0.0.0.0:9203"` |
| `worker.browser_observer.public_address` | string | none | required, host and port | `"worker.example.com:9203"` |
| `worker.browser_observer.tls_cert_file` | string | none | required | `"/etc/hadd/browser.crt"` |
| `worker.browser_observer.tls_key_file` | string | none | required | `"/etc/hadd/browser.key"` |
| `worker.browser_observer.allowed_origins` | list of strings | none | required, `https` origins, no path or `*` | `["https://hadd.example.com"]` |
| `require_moderator` on an `ssh` target | boolean | `false` | only on a target that records sessions | `-require-moderator true` |

Without the `browser_observer` block there is no browser listener.

## Security and audit

The controller checks the grant when it issues the token, and the worker asks the
controller again while you watch, so removing the grant ends the watching. The
worker writes an audit event when a watcher attaches, detaches or is refused,
with the fields `session_id`, `user_id`, `role`, `event_type` and `reason`.
Tokens and session output are never in these events.

## Limits

- Only recorded `ssh` sessions can be watched or moderated.
- A session takes at most 8 watchers at once.
- The browser page watches only and cannot moderate.
- Output from before you attach is not shown.
