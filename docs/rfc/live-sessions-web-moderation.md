# RFC: moderate a live session from the web UI

Status: proposed. Nothing here is built. The [open decisions](#open-decisions)
are for the owner.
Tracking: epic #70, issue #1411.
Builds on: [watch a live session from the web UI](live-sessions-web-ui.md) and
[live sessions](live-sessions.md).

## Problem

A session that requires a moderator carries data only while one is watching.
The worker drops a moderator who falls more than 5 seconds behind, and learns
what has arrived from a websocket ping. A browser answers a ping by itself, also
when the tab is hidden, so a ping says nothing about what anyone can see. A
browser can count as a moderator only if the page itself says what it has shown.

## What this can and cannot prove

The page can report that it has drawn the output in a visible tab. It can not
report that a person is reading it, and a moderator who changes the page can
report anything. The same is true of `hadd sessions moderate` in a terminal
nobody looks at. A moderator is trusted; this design protects against the page
counting by accident, not against a dishonest moderator.

## Design

### Confirmations

The browser listener of [watching](live-sessions-web-ui.md) gets one message
from the page, for a moderator only:

```json
{"shown": 42}
```

`shown` is the number of output messages drawn so far. The page sends it from an
animation frame callback that runs after the terminal emulator has processed the
output, so a tab that is not being painted does not send it. It sends it after
new output, and at least every 2 seconds while the page is visible, also when
there is no output.

The worker accepts nothing else. A message of another form, one over 64 bytes, a
number that goes down or is higher than what was sent, or one from an observer
closes the connection. No message carries input to the session.

### When a browser counts

- Not before its first confirmation. Until then the user's connection keeps
  waiting.
- It stops counting when 5 seconds pass without a confirmation, or when output
  has waited 5 seconds to be confirmed. It is dropped, as a slow command line
  moderator is, and the user's connections end if no other moderator remains.
- When the page becomes hidden it stops confirming (decision 1).
- The controller is told the moderator is attached only while it counts.

The command line moderator is unchanged.

### The page

- A moderator sees **Moderating**, that the user's session depends on this page
  staying visible, and an **End session** button that is the existing cancel
  action. It asks for confirmation.
- The terminal is drawn at the size of the session. If it does not fit the
  window it is scaled down, never cut off (decision 3).
- When the worker drops the page it says so and why. Moderating again is a new
  action by the user; the page does not reconnect by itself.

### Controller, grants and audit

No new grant and no new endpoint: `POST /v1/sessions/{id}:moderate` issues the
token, and the web UI offers **Moderate** only when `authorized_actions` has
`moderate`. Ending the session also needs `read`, as on the command line. The
audit events are those of the existing endpoint.

### Enforcement first

Until the worker requires confirmations, the browser listener refuses a token
whose role is moderator. This applies to the watch-only listener as well: it
must not count a browser as a moderator by way of the ping. Tests show that a
moderator who only answers pings never releases a waiting connection.

A worker says in the addresses it reports whether it takes browser moderators,
so that the web UI offers **Moderate** only where it works.

## Order of work

1. The watch-only listener and page (#1409, #1410), refusing moderator tokens.
2. Confirmations in the worker, with the capability.
3. The moderator view in the web UI, and documentation.

## Open decisions

1. **A hidden tab.** Looking at another tab for more than 5 seconds would end
   the user's connections. *Recommendation:* keep that: the same 5 seconds as a
   slow moderator, and the page warns before moderating starts. A longer grace
   period would let the session run unwatched.
2. **Someone who walks away** with the page visible. *Recommendation:* no
   activity check in the first version; the command line has none either, and
   one can be added to both later.
3. **A window too small for the terminal.** *Recommendation:* scale the terminal
   down and keep counting. Refusing to count below some size depends on screen
   and eyesight, and no fixed limit is right.
4. **Why a browser moderator was dropped.** *Recommendation:* reuse the reason
   `lagged`, and word it in the page as "this page stopped showing the session".
   A new reason would change what the command line and audit readers know.
5. **Turning it off.** *Recommendation:* a setting of the browser listener,
   `allow_moderators`, off by default, so an operator who wants moderators to
   use the command line keeps that. It is rejected as "not yet supported" until
   step 2.
6. **Order.** *Recommendation:* build this only after watching in the browser has
   been used, as it reuses its page and listener.
