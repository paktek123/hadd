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

These examples use a `tcp` target whose default port is the port of the
application. The worker relays the bytes and does not read them, so it records
no requests and adds no credential. For that, use an
[`http` target](#http-targets).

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

## HTTP targets

On an `http` target the worker reads each request, can add a credential and
writes an audit event for it.

```bash
hadd targets create http -scope-id p_1234567890 -name wiki \
  -address wiki.internal.example.com \
  -upstream-ca-certificate file://wiki-ca.pem

hadd targets add-credential-sources -id thttp_1234567890 \
  -injected-application-credential-source credup_1234567890

hadd connect http -target-id thttp_1234567890 -style browser
```

| Flag | Meaning |
|---|---|
| `-scheme` | `https` (the default) or `http`. |
| `-upstream-ca-certificate` | PEM CA bundle that verifies the application. Without one the worker's system roots are used. A value containing a private key is refused. |
| `-upstream-tls-server-name` | Name the certificate is verified against, also sent as the `Host` header. |
| `-default-port` | Port of the application: 443 for `https`, 80 for `http`, when not given. |

The same settings are the API attributes `scheme`, `ca_certificate`,
`tls_server_name` and `default_port`.

In the admin UI, choose **HTTP** as the type of a new target. The form has the
scheme, the default port and client port, and for `https` the CA certificate and
TLS server name. Choosing `http` removes those two. Add a credential on the
target's **Injected application credentials** tab; an `http` target has no
brokered credentials tab.

A session keeps the scheme, CA bundle, server name and credential injection the
target had when the session was authorized. Editing the target changes new
sessions only.

What works and what does not:

- A username with a password is injected as Basic authentication, and a token
  as Bearer (see below). A session with any other kind of credential is refused.
- A target takes one injected credential source. Adding a second is refused.
- No credential is sent over `http`. A session of an `http` application with a
  credential source is refused.
- Audit events must be enabled. Without them sessions are refused.
- There is no session recording.
- The local listener speaks plain HTTP on a loopback address. The worker
  connects to the application.

### Bearer tokens

A static `json` credential with a `token` key is injected as
`Authorization: Bearer`. Only `http` targets accept a `json` credential as an
injected application credential.

```bash
hadd credentials create json -credential-store-id csst_1234567890 \
  -string-kv token=env://API_TOKEN

hadd targets add-credential-sources -id thttp_1234567890 \
  -injected-application-credential-source credjson_1234567890
```

A `json` credential without a `token` string refuses the session.

A Vault generic credential library with the credential type `bearer_token` can
supply the token instead, so that each session gets one Vault has just issued.
It reads the `token` field of the Vault response. Name another field with
`token_attribute`; a KV version 2 secret and a JSON pointer such as
`/auth/client_token` also work.

```bash
hadd credential-libraries create vault-generic \
  -credential-store-id csvlt_1234567890 \
  -vault-path secret/data/app \
  -credential-type bearer_token \
  -credential-mapping-override token_attribute=api_key

hadd targets add-credential-sources -id thttp_1234567890 \
  -injected-application-credential-source clvlt_1234567890
```

A session is refused if the field is missing or is not a string. `ssh`,
`postgres` and `mysql` targets refuse to inject such a library.

The token must not contain white space. `-string-kv` trims it from a `file://`
or `env://` value, but `-object` and the API keep it as sent: a token with a
trailing newline, as read from a file, is accepted when the session is
authorized and every connection is then refused.

### Audit events

The worker writes one audit event for each request it forwards, to the audit
sinks in the worker's configuration. The operation is `http-request`, and the
details hold the session id, connection id, method, first segment of the path,
status and request and response byte counts. Headers, bodies, query values and
later path segments are left out.

Know these limits before you rely on it:

- An application can echo a request header back in a response, credential
  included. The worker cannot prevent that.
- Cookie names are prefixed with a value of the target, so scripts that read a
  cookie by name stop working. Other servers on the same loopback host receive
  the cookies too, since browsers do not separate them by port.
- A browser too old to send `Sec-Fetch-Site` lets another web page send `GET`
  requests to the listener.
- Other users of your machine can reach the listener while the session is open.

The design is in [the RFC](rfc/http-target.md).

## Masking

The controller configuration can require that the worker masks sensitive text in
the responses of an `http` target. See
[masking on http targets](masking-and-guardrails.md#masking-on-http-targets).
