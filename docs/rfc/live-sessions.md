# RFC: live session observation and moderated sessions

Status: Accepted. The owner approved this design for building on 2026-12-27, with
the answers under "Decided on approval".  
Tracking: epic #70, issue #71

## What exists today

Clients reach a session through the worker that serves it. Nothing lets a second
user see a session. The `session` resource has no `observe` or `moderate`
action.

## Summary

An authorized observer watches the output of a live SSH session. A target can
require a moderator, so that no connection is made until one is watching.

## Decisions proposed

### Path of the stream

The observer connects to the worker that serves the session, not to a relay in
the controller. A controller relay would put session plaintext into the
controller and make it carry every watched stream.

1. The observer calls `POST /v1/sessions/{id}:observe` on the controller.
2. The controller checks the grant and returns a short lived authorization bound
   to that session, user and worker.
3. The observer connects to the worker with it. The worker confirms it with the
   controller over its authenticated channel before sending anything. No
   confirmation, no output.

The stream is output only. An observer cannot send input. A slow observer is
dropped and told so; it never delays the session. Output that is masked for the
session is masked for observers too, and if that cannot be guaranteed the
observation is refused.

The controller rechecks observers when grants change and when the session ends,
and the worker drops an observer whose authorization has expired.

Only terminal output is shown: that of a shell, or of a command run with a pty.
File transfers (the `sftp` subsystem, `scp`), other commands run without a pty
and forwarded connections are not shown, so an observer does not see what they
read or print. The documentation must say so.

### Grant actions

- `observe` on `session`: watch a session.
- `moderate` on `session`: watch it, count as its moderator and terminate it.

A user never moderates their own session. Neither action is implied by `read`,
`list` or `cancel`.

A grant with `actions=*` on sessions **does** include `observe` and `moderate`,
as it includes every other action. Roles that hold such a grant gain watching,
and terminating as moderator, on upgrade. The documentation and the changelog
of the release that adds the actions must say so.

### Moderated sessions

A target option `require_moderator`:

- the session is authorized as usual, a worker is assigned at that point so
  that a moderator can attach to it, and the session is pending;
- the controller refuses `AuthorizeConnection` until a moderator is attached;
- when the last moderator leaves, the worker closes the connections.

No new session state is needed: the check is made at connection time. The
assigned worker is stored with the session. A lost link between worker and controller counts as no moderator.

`require_moderator` is rejected as "not yet supported" until both the refusal in
`AuthorizeConnection` and the worker's termination are merged. It is only
accepted on target types whose handler enforces it.

### Audit

Events for observer attached, observer detached (with the reason), session
terminated by a moderator and connection refused for lack of a moderator. They
carry ids and reasons, never session content.

## Order of work

1. Fan-out in the worker with bounded buffers (#72; the first slice,
   `internal/daemon/worker/observe`, is merged and not wired).
2. Grant actions and the `:observe` authorization, refused until step 3.
3. Worker observer endpoint.
4. #73 `require_moderator`, enforcement before the option is accepted.
5. #74 `hadd sessions watch` and `hadd sessions moderate`, documentation.

## Decided on approval

- Existing `actions=*` grants on sessions include `observe` and `moderate`. This
  replaced the proposal that the two actions had to be named.
- The person being watched is told: the client prints a notice.
- A session that is not recorded can not be observed.
- A worker is assigned when the session is authorized, so a moderator can attach
  before the first connection.
