# RFC: `http` target type

Status: Accepted. The owner approved this design on 2026-12-27, with the cookie
name prefix and with only the first path segment in audit events.  
Tracking: epic #65, issue #66

## What exists today

- `hadd connect http` (`internal/cmd/commands/connect/http.go`) starts `curl`
  against the local proxy of an ordinary session. The worker relays bytes and
  does not read HTTP, so it can neither add a credential nor record requests.
- The worker picks a handler from the session input the controller sends
  (`internal/daemon/worker/proxy/selection`). An explicit plain relay is
  accepted only for `tcp`, `rdp` and `ssh` endpoints, so a new `http` endpoint
  is refused until a handler and input exist for it. That is the right default.

## Summary

Add an `http` target whose worker handler is a reverse proxy: it parses
requests, adds injected credentials, verifies the upstream and emits one audit
event per request.

## Decisions proposed

### How a client reaches the application

A local listener opened by `hadd connect http`, as for every other target. A
hostname served by the worker would need public DNS, certificates and a second
way of authenticating a browser. It is left out of scope.

The client to worker leg is the existing session transport. The client speaks
plain HTTP to the loopback listener; TLS to the application starts at the
worker.

Because the worker adds a credential, a web page open in the user's browser must
not be able to use the listener. The handler refuses a request:

- whose `Host` is not `localhost` or a loopback address (this stops DNS
  rebinding);
- with an `Origin` that is not the same as `Host`;
- with a `Sec-Fetch-Site` other than `same-origin` or `none`. `same-site`
  must be refused too: a page on another port of `localhost` counts as the same
  site and may send a `GET` without `Origin`.

Other local users of the same machine can reach the listener, as they can for
any session today.

Only after a request has passed these checks, the handler rewrites its `Origin`,
if it has one, to the origin of the application, so that an application that
checks it against its own name accepts writes and WebSocket upgrades. A refused
request is never forwarded. The application therefore can not use `Origin` to
tell requests apart; the checks above take that place.

`TRACE` and `TRACK` are refused, since a server answers them with the request
headers, the injected credential included. Request trailers are not forwarded.

A browser too old to send `Sec-Fetch-Site` is not protected against such a
`GET`; the documentation must say so.

### Upstream TLS

`https` is the default. The handler verifies the certificate against the
target's CA bundle, or the system roots when none is set, and against the
target's server name. There is no option to skip verification. `http` upstreams
are allowed only for a target with no injected credential.

The `Host` sent upstream is the server name, with the port of the target when it
is not the default for the scheme.

### Credential injection

Credential libraries of type `username_password` (Basic) or a single token
(Bearer). The credential travels to the assigned worker inside the session
input, encrypted, as decided for SSH on #6. Client supplied `Authorization`
headers are removed when the handler injects one, and hop-by-hop headers are
removed. A missing or unreadable credential refuses the session.

An application can echo a request header back in a response. The proxy cannot
prevent that, and the documentation must say so.

### Cookies and redirects

- `Set-Cookie`: the `Domain` attribute is removed so that the cookie binds to
  the local address. `Secure` cookies are passed on unchanged.
- Browsers do not keep cookies apart by port, so the cookies of one session
  are also sent to every other listener on the same loopback host. The handler
  prefixes each cookie name it passes to the client with a value unique to the
  target, sends upstream only cookies with that prefix, and removes the prefix.
  A cookie of one application therefore never reaches another application
  through hadd. Other local servers on that host still receive it, which the
  documentation must say.
- `Location`: a URL on the upstream origin is made relative. Any other URL is
  passed on unchanged, and the browser then leaves the session.
- Response bodies are not rewritten. Applications that build absolute URLs need
  to be configured for it.

### Session lifetime

Expiry and cancel close every connection, including upgraded (WebSocket) ones.
The connection limit counts connections, not requests.

### Audit

One event per request: session id, connection id, method, the first segment of
the path, status and byte counts. No headers, bodies, query values or later path
segments, since some applications put tokens in paths. A segment longer than
2048 bytes is cut.

These are audit events. A session is refused when audit events are disabled, and
a connection is closed when one can not be written. There is no setting to run
unaudited.

## Order of work

1. #67 domain, migration and store. The API refuses to create an `http` target
   ("not yet supported").
2. A new `HttpSessionInput` message, controller support and the `selection`
   case.
3. #68 the handler. Only then does the API accept `http` targets.
4. #69 CLI, audit event, documentation.

Steps 1 to 3 and the API and CLI of #67 are done. A session keeps the upstream
scheme, CA bundle, server name and credential injection of the time it was
authorized.

## Decided on approval

- Cookie names are prefixed, although that breaks scripts that read cookies by
  name, such as some anti-CSRF schemes. The documentation must say so.
- Audit events carry only the first path segment.
- Basic authentication over an `http` upstream is never allowed, a private
  network included.
