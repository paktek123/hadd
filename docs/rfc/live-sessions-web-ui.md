# RFC: watch a live session from the web UI

Status: Proposed. Design only, nothing here is built.  
Tracking: epic #70  
Builds on: [live sessions](live-sessions.md)

## Problem

A live session can be watched with `hadd sessions watch` and moderated with
`hadd sessions moderate`. The web UI can do neither.

A browser can not use the worker endpoint those commands use. The endpoint takes
the session ID from the TLS server name, needs the `hadd-observe-v1` ALPN
protocol, and presents the certificate of the session, which the client pins. A
web page controls none of the three.

## What stays as decided

- Roles with `actions=*` on sessions include `observe` and `moderate`.
- The watched user is told.
- Only a recorded session can be watched.
- A worker is assigned when the session is authorized.
- The watcher connects to the worker. Session output does not pass through the
  controller.

The web UI adds no grant and no way around a check. The controller issues the
same token and confirms it in the same way, and the worker writes the same audit
events and the same notice to the user.

## Proposed

### Step 1: show the command

On an `ssh` session that is pending or active, and whose `authorized_actions`
include `observe`, the sessions page offers **Watch**. It shows the
`hadd sessions watch -id <session id>` command to copy, and the `moderate`
command when that action is allowed. It needs no change to the controller or
the worker.

### Step 2: watch in the browser

#### A worker listener for browsers

A worker can be given a second listener for browser observers. It is off unless
configured, and has:

- a TLS certificate that the operator provides and browsers trust;
- the public address that browsers use;
- the web origins allowed to connect. A request with another origin, or with
  none, is refused.

It serves only `/v1/observe/<session id>` and proxies nothing. The session ID is
in the path because a web page can not choose the TLS server name. The token is
the first websocket message and is never in a URL. The token check, the repeated
confirmation, the limits on refused attempts and the audit events are those of
the existing endpoint.

The worker reports the public address to the controller, and `:observe` returns
it in a new field, `web_addresses`. With no such address the web UI offers only
the command of step 1. The worker configuration is rejected as "not yet
supported" until the listener enforces all of the above.

The controller's default content security policy allows the web UI to connect
only to the controller. The operator adds each worker address to `connect-src`
with `custom_ui_response_headers`. The controller does not add them itself, so a
worker can not widen the policy of the web UI.

#### What is sent

The existing endpoint sends only output. A browser also has to know the size of
the terminal, so this endpoint sends the columns and rows as a text message when
the watcher attaches and when they change. Output stays in binary messages, and
the close reason says why it ended.

The watched user writes the output. The command line client removes every
terminal sequence that is not text, color, cursor movement or screen editing. The
worker applies that same filter before it sends to a browser, so there is one
implementation of it. The page draws the result with a terminal emulator and
never puts it into the page as HTML.

#### The page

- It shows that it is read only, and that the watched user has been told.
- It shows output from the moment of attaching. Earlier output is not replayed,
  so a full screen program can look wrong until it redraws.
- When it ends, it says why, with a text for each known reason. It does not show
  other text from the worker.
- A refusal by the controller, for example for a session that is not recorded,
  is shown as the controller words it.
- Leaving the page closes the connection. It does not reconnect by itself.

#### Limits

The worker that serves the session must be reachable from the browser. A
deployment whose sessions are served by workers that only other workers can
reach keeps to the command line.

## Moderating from the browser

Not proposed here. A moderator counts only while output reaches them. The worker
learns that from a websocket ping, and a browser answers a ping by itself, also
when the tab is hidden and nobody sees the terminal. Counting a browser as a
moderator needs the page to confirm what it has drawn, and to stop confirming
when it is hidden. That is a message from the watcher to the worker, which the
protocol does not allow today. It should be designed on its own.

Ending a session stays the existing cancel action in the web UI.

## Alternatives

- **Relay through the controller.** The browser would need only the controller,
  with no certificate or policy change on workers. It reverses the decision in
  [live sessions](live-sessions.md) and puts session plaintext into the
  controller.
- **Desktop client only.** The desktop client could run the command line client,
  which already speaks the protocol. The administrators who watch sessions use
  the web UI.

## Order of work

1. Step 1 in the web UI.
2. Move the terminal filter where the worker and the command line client share
   it.
3. The worker listener, with the size messages, and `web_addresses`.
4. The page in the web UI and the documentation.

## Open questions

| Question | Recommendation |
| --- | --- |
| Is a second worker listener with its own certificate acceptable, or should the controller relay after all? | The listener. It keeps session output off the controller, and costs only operators who want browser watching. |
| Ship step 1 on its own first? | Yes. It is small and useful without the rest. |
| Should the browser moderate in the first version? | No. Watch only, as above. |
| Which terminal emulator? The web UI has a recording player, and whether it can draw a live stream has not been checked. | Check the player first. If it can not, add `xterm.js` (MIT), a new dependency for the owner to accept. |
| Who adds worker addresses to the content security policy? | The operator. |
