# RFC: live session observation and moderated sessions

Status: Proposed. Needs technical and security approval before #72 to #74 are
wired.  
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

### Grant actions

- `observe` on `session`: watch a session.
- `moderate` on `session`: watch it, count as its moderator and terminate it.

A user never moderates their own session. Neither action is implied by `read`,
`list` or `cancel`.

**Security question:** existing grants with `actions=*` on sessions would gain
both actions on upgrade. The proposal is that `observe` and `moderate` must be
named explicitly and are not matched by `*`. That differs from every other
action and needs a decision.

### Moderated sessions

A target option `require_moderator`:

- the session is authorized as usual and is pending;
- the controller refuses `AuthorizeConnection` until a moderator is attached;
- when the last moderator leaves, the worker closes the connections.

No new stored session state is needed: the check is made at connection time. A
lost link between worker and controller counts as no moderator.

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

## Open questions for review

- Must the session user be told that they are being watched? This RFC proposes
  yes: the client prints a notice when a session is observable.
- Should observation of a session that is not recorded be allowed at all?
- Which worker does a moderator attach to before the first connection? A
  pending session has no worker yet: it is chosen when the client connects, and
  that connection is refused until a moderator is attached. This needs an answer
  before step 4, for example by assigning the worker when the session is
  authorized.
