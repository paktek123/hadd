# Watch and moderate live sessions

`hadd sessions watch` shows the terminal output of another user's live session.
`hadd sessions moderate` does the same for a moderator, who may also end the
session.

> **Not usable yet.** Only recorded sessions can be watched or moderated, and no
> target accepts session recording yet
> ([#11](https://github.com/paktek123/hadd/issues/11)). Until it does, the
> controller refuses both commands for every session. This page describes what
> they will do.

## Business case

An organisation that lets people into production wants a second pair of eyes on
some of that work, while it happens and not only afterwards: a change under
four-eyes rules, a vendor on a live system, or an incident where a colleague
follows along.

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

## Moderated sessions

> No target can be set to require a moderator yet
> ([#73](https://github.com/paktek123/hadd/issues/73)). This is how such a
> session behaves.

A session that requires a moderator carries nothing unless one is watching.

- The user's connection waits until a moderator attaches, the user gives up, or
  the session is canceled or expires. No more than 8 connections of a session
  wait at once.
- When the last moderator leaves, the user's connections end.
- Only what the moderator is shown is carried: a shell, or a command run with a
  terminal. Commands without a terminal, file transfers, forwarding and
  environment variables are refused.
- Only ssh sessions the worker terminates can be moderated. A session of another
  kind that requires a moderator is refused, as is one that runs a runbook.

A moderator sees what the terminal shows. What the user types while the terminal
does not echo it, such as a password, is not shown.
