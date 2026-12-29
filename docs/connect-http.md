# Connect to a web application

`hadd connect http` authorizes a session against a target, opens the local
proxy and starts `curl`, or your browser, pointed at it.

## Business case

Internal web applications (dashboards, admin panels, CI servers) are often
reachable only over a VPN that opens a whole network. With this command a user
reaches one application, for the length of one session, and the session is tied
to their identity. Security teams narrow what a login can reach, and users open
the application with one command instead of copying a port number from
`hadd connect` into a browser.

## What an organisation uses it for

1. **Admin panels.** A support engineer opens an internal admin panel that is
   not exposed to the office network.
2. **On call.** A responder opens a metrics dashboard during an incident.
3. **Vendors.** A contractor gets a grant on one application and nothing else
   on the network.
4. **Scripts.** A job calls an internal API with `curl` through a session.
5. **Audit.** An auditor asks who reached an application; each run is a hadd
   session tied to a user and a target.

## Examples

The target is a `tcp` target whose default port is the port of the application.
The worker relays the bytes and does not read them, so it records no requests
and adds no credential.

Call an application with `curl`:

```bash
hadd connect http -target-id ttcp_1234567890 -path /healthz
```

Open it in your default browser. The proxy runs until the session ends or you
press Ctrl-C:

```bash
hadd connect http -target-id ttcp_1234567890 -style browser
```

With `-style browser` the URL is the local listener, `https://127.0.0.1:<port>`,
so the browser warns that the certificate does not match. For an application
that serves plain HTTP add `-scheme http`. The connection between your machine
and the worker is encrypted either way.

`-host` sets the host name that `curl` uses for the `Host` header and for TLS,
and `-method` sets the request method.

Any user on your machine can connect to the local listener while the session is
open, as for other `hadd connect` commands.

## Not available yet

The `http` target type, where the worker reads each request, adds a credential
and records it, can not be created yet. Its design is in
[the RFC](rfc/http-target.md).
