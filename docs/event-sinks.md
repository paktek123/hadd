# SIEM event sinks (http, syslog and otlp)

Event sinks stream hadd audit and system events to the tools a security team
already uses. Besides the file and stderr sinks, an `events` stanza can define
`http` (Splunk HEC or a generic JSON webhook), `syslog` (RFC 5424 over TLS, TCP
or UDP) and `otlp` (OTLP/HTTP JSON to an OpenTelemetry collector) sinks. The
sinks are validated strictly when the configuration loads, deliver in bounded,
best-effort batches, and fail closed: a configuration that cannot be built (for
example an unresolvable secret reference) is refused at startup instead of
silently dropping audit data.

## Business case

Audit events that only live in a file on each controller are hard to search,
easy to lose with the host and invisible to the people who watch for abuse.
Security and compliance teams need access, session and approval events in one
searchable place, retained under their own policy. Platform and SRE teams need
the same stream to build alerts. Auditors need evidence that events leave the
system through a protected channel. Without a sink, every investigation starts
with logging in to individual hosts, and an event on a lost host is gone. With
sinks, events reach the SIEM or collector over TLS with secrets kept out of the
configuration file. These controls support audit-logging and monitoring
requirements in common security frameworks; they do not by themselves make an
organisation compliant with any of them.

## What an organisation uses it for

1. **Central search (small team).** A five-person platform team runs one
   controller. They add an `otlp` sink to their collector so access events appear
   next to application logs and they can search one place during an incident.
2. **Splunk retention (large organisation).** The security team adds an `http`
   sink with `format = "hec"` so session and authentication events land in the
   Splunk index that has the retention their policy requires.
3. **Legacy syslog infrastructure.** A bank with an existing log relay adds a
   `syslog` sink over `tls` with a private CA, so events enter the relay through
   the channel the network team already approved.
4. **Incident response.** After a suspected credential misuse, the responder
   filters the sink's stream by event type and time to rebuild who connected to
   which target, without access to controller hosts.
5. **Audit evidence.** An auditor asks how events leave the system. The team
   shows the sink stanza (https or TLS only, secret references, no skip-verify
   option) and the event stream received at the SIEM.
6. **Collector outage.** The collector is down for maintenance. The sink queue
   retries, then drops and counts the batches; the controller keeps serving.
   The file sink (the only one with `delivery_guarantee = enforced`) still has
   the full record.

## Examples

Every `sink` block below goes inside an `events { ... }` stanza of the
controller configuration. Secrets are references only: `env://NAME` or an
absolute `file:///path`.

Splunk HEC:

```hcl
events {
  sink {
    name        = "splunk"
    event_types = ["audit"]
    format      = "cloudevents-json"
    type        = "http"
    http {
      url    = "https://splunk.example.com:8088/services/collector"
      token  = "env://SPLUNK_HEC_TOKEN"
      format = "hec"
    }
  }
}
```

Generic JSON webhook (body is a JSON array, `Authorization: Bearer <token>`):

```hcl
http {
  url    = "https://events.example.com/ingest"
  token  = "file:///etc/hadd/webhook.token"
  format = "json"
}
```

Syslog over TLS with a private CA, and with mutual TLS:

```hcl
syslog {
  address = "logs.example.com:6514"
  ca_file = "file:///etc/hadd/log-ca.pem"
}

syslog {
  address          = "logs.example.com:6514"
  client_cert_file = "file:///etc/hadd/client.pem"
  client_key_file  = "file:///etc/hadd/client.key"
}
```

Plaintext syslog is allowed only on an explicit opt-in:

```hcl
syslog {
  network            = "udp"
  address            = "10.0.0.5:514"
  insecure_plaintext = true
}
```

Sending to a private address needs an explicit allow-list (default is empty):

```hcl
http {
  url                 = "https://siem.internal.example.com/ingest"
  token               = "env://SIEM_TOKEN"
  format              = "json"
  allow_private_cidrs = ["10.20.0.0/16"]
}
```

Refusals (the configuration fails to load; messages never contain the URL,
address or secret reference):

| Configuration | Error text (after `invalid parameter: `) |
|---|---|
| `url = "http://..."` | `http url must use https` |
| `token = "abc12345"` | `http token must be an env:// or file:// reference, inline values are not allowed` |
| `format = "xml"` | `http format must be "hec" or "json"` |
| `delivery_guarantee = "enforced"` | `network sinks are best-effort and cannot satisfy delivery_guarantee = enforced` |
| `network = "udp"` without opt-in | `plaintext syslog (tcp, udp) requires insecure_plaintext = true` |
| `ca_file` with `network = "tcp"` and `insecure_plaintext = true` | `tls options require network tls` |
| `client_cert_file` without `client_key_file` | `client_cert_file and client_key_file must be set together` |
| `allow_private_cidrs = ["0.0.0.0/0"]` | `allow_private_cidrs must not contain a wildcard prefix` |
| `otlp` with `batch_size = 5000` | `otlp batch_size must be between 1 and 1000` |
| unknown key such as `skip_verify` | the configuration fails to parse |

End-to-end walk-through (use case 1): add the `otlp` sink from the example in
the configuration section, export `OTLP_TOKEN` in the controller environment and
start the controller. If the variable is unset, startup fails and no events are
sent. With it set, the collector receives one `POST <url>/v1/logs` per batch,
and each event is one log record whose `event.type` attribute is the event type.

## Recipes: Datadog and Elastic

The `http` sink authenticates only with `Authorization: Splunk <token>` or
`Authorization: Bearer <token>`. To reach Datadog or Elasticsearch, send `otlp`
to an OpenTelemetry Collector that you run and let the collector forward. The
collector needs a publicly resolvable hostname and a TLS certificate the
controller trusts.

In the controller configuration (the same block serves both recipes):

```hcl
events {
  sink {
    name        = "otel-forwarder"
    event_types = ["audit"]
    format      = "cloudevents-json"
    type        = "otlp"
    otlp {
      url     = "https://collector.example.com:4318"
      headers = { "Authorization" = "env://OTLP_AUTHORIZATION" }
    }
  }
}
```

These variables belong to different processes. The controller reads
`OTLP_AUTHORIZATION`, which holds the whole header value, `Bearer <token>`. The
collector reads `OTLP_TOKEN` in its own environment, which holds only the same
`<token>`, without `Bearer`.

A collector configuration for Datadog:

```yaml
extensions:
  bearertokenauth:
    token: ${env:OTLP_TOKEN}
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
        tls:
          cert_file: /etc/otel/tls.crt
          key_file: /etc/otel/tls.key
        auth:
          authenticator: bearertokenauth
exporters:
  datadog:
    api:
      key: ${env:DD_API_KEY}
service:
  extensions: [bearertokenauth]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [datadog]
```

For Elasticsearch, keep the `extensions` and `receivers` blocks and replace the
`exporters` and `service` blocks:

```yaml
exporters:
  elasticsearch:
    endpoints: ["https://elastic.example.com:9200"]
    api_key: ${env:ELASTIC_API_KEY}
service:
  extensions: [bearertokenauth]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [elasticsearch]
```

The `bearertokenauth` extension and the `datadog` and `elasticsearch` exporters
are part of the collector's contrib distribution. Check their settings against
the documentation of the collector version you run. The Datadog exporter also has
an `api.site` setting; set it if your account is not on the default US site.

## Configuration reference

| Key | Applies to | Type | Default | Limits | Example |
|---|---|---|---|---|---|
| `url` | http, otlp | string | required | https only, no userinfo or fragment | `https://otel.example.com:4318` |
| `token` | http | string | required | `env://NAME` or absolute `file://` | `env://SPLUNK_HEC_TOKEN` |
| `format` | http | string | required | `hec` or `json` | `hec` |
| `headers` | otlp | map | empty | at most 16, names `[A-Za-z0-9-]+`, values are secret references | `{ "Authorization" = "env://OTLP_TOKEN" }` |
| `batch_size` | otlp | int | 100 | 1 to 1000 | `100` |
| `timeout` | otlp | duration | `10s` | `1s` to `1m` | `10s` |
| `network` | syslog | string | `tls` | `tls`, `tcp`, `udp` | `tls` |
| `address` | syslog | string | required | `host:port` | `logs.example.com:6514` |
| `insecure_plaintext` | syslog | bool | `false` | required for `tcp` and `udp` | `true` |
| `ca_file`, `client_cert_file`, `client_key_file` | syslog | string | empty | absolute `file://`, `tls` only | `file:///etc/hadd/log-ca.pem` |
| `allow_private_cidrs` | http, syslog | list | empty | no `0.0.0.0/0` or `::/0` | `["10.20.0.0/16"]` |
| `delivery_guarantee` | all network sinks | string | best-effort | `enforced` refused | `best-effort` |

## Security and audit

- TLS 1.2 or later, with no option to skip verification and no proxy or
  redirect following. Private, loopback, link-local and metadata destinations
  are refused unless allow-listed per sink.
- Tokens and header values are secret references resolved at startup; the
  config types print as `redacted`.
- Errors, logs and system events never contain entry contents, URLs, tokens or
  collector response bodies. Dropped batches are counted (`Dropped`) and
  `Close` returns an error wrapping `ErrDropped` when anything was lost.
- What the sinks carry is the event stream selected by `event_types`; the sink
  itself adds no new audit event.

## Limits

- Network sinks are best-effort and can never satisfy `delivery_guarantee =
  enforced`; entries still queued when the process is killed are lost.
- Requests are bounded: the `http` body is at most 8 MiB and the response read
  at most 4 KiB; `http` and `syslog` timeouts default to 10s and 5s.
- The `otlp` sink leaves out an event larger than 512 KiB and sends the rest of
  the batch; the whole batch is then counted as dropped.
- The `otlp` sink sends a batch of more than 512 KiB as several requests. If a
  later request fails, the retry sends the earlier ones again, so a collector
  can receive duplicates.
- The `otlp` block has no `allow_private_cidrs`; the collector needs a publicly
  resolvable hostname.

## How the transports behave

The sections below describe each transport library in detail.

## `internal/event/httpsink` (Splunk HEC and generic JSON webhook)

| Property | Behaviour |
|---|---|
| Scheme | `https` only; no userinfo, fragment or opaque URL |
| TLS | minimum 1.2; no option to skip verification; system roots unless `RootCAs` is set |
| Redirects / proxy | never followed; no proxy from the environment |
| Dialing | `netguard.Dialer`: loopback, private, link-local and metadata addresses are refused unless explicitly allow-listed with `AllowedCIDRs` |
| Token | at least 8 printable ASCII bytes; never printed (`String`/`GoString` are redacted) |
| Timeout | default 10s, maximum 60s |
| Body | at most 8 MiB; the response read is bounded to 4 KiB |
| `hec` format | body is one `{"event":<entry>}` object per entry, `Authorization: Splunk <token>` |
| `json` format | body is a JSON array of the entries, `Authorization: Bearer <token>` |

## `internal/event/syslogsink` (RFC 5424 over UDP, TCP or TLS)

Entries are framed by `internal/event/syslogfmt`: a datagram for UDP, an
octet-counted frame for TCP and TLS.

| Property | Behaviour |
|---|---|
| Networks | `udp`, `tcp`, `tls` |
| Address | `host:port`, both required |
| TLS | minimum 1.2 and fixed; no option to skip verification; optional `RootCAs`, `ServerName` and client certificate (mutual TLS) |
| TLS options on `udp`/`tcp` | rejected as invalid configuration |
| Timeouts | dial and write default to 5s; negative values are invalid |

## `internal/event/otlpjson` (OTLP/HTTP JSON encoder and exporter)

`internal/event/otlpjson` is a library. It encodes log records as an OTLP/HTTP
JSON `ExportLogsServiceRequest` (string nanosecond timestamps, sorted
attributes, bounded record count and size) and posts it to a collector.

- It posts over TLS only. Plain `http://` endpoints, URLs that carry
  credentials and a nil client are refused.
- A non-2xx reply is returned as a fixed error. The error does not echo the
  collector's response body.

The `otlp` sink uses this encoder through `internal/event/otlpsink`, described below.

## `internal/event/otlpsink` (OTLP/HTTP JSON sink)

`internal/event/otlpsink` is the delivery half of the `otlp` sink. It is
registered through the same network sink factory as `http` and `syslog`.

- Each batch becomes one `ExportLogsServiceRequest` posted to `<url>/v1/logs`.
  Every event is one log record: the body is the full event JSON, the severity
  is `INFO`, the timestamp comes from the event's `time` (send time if it is
  missing), and `event.type` carries the event type.
- The configured headers are sent on every request. Their values are secret
  references (`env://` or `file://`), resolved when the sink is built, and never
  printed or logged.
- Batches are sent by the sink queue, which batches and retries. A 5xx,
  408 or 429 reply or a transport failure is retried, then the batch is dropped
  and counted. Other 4xx replies (for example rejected credentials) are not
  retried, and the batch is dropped and counted.
- Only https is used, through the same guarded dialer as the `http` sink.
  Collectors on private, loopback or link-local addresses are refused. The
  `otlp` block has no `allow_private_cidrs` option, so the collector must have
  a publicly resolvable hostname.

Example collector receiver (OTLP/HTTP with TLS):

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
        tls:
          cert_file: /etc/otel/server.crt
          key_file: /etc/otel/server.key
```

## Delivery semantics: best-effort only

Network sinks are **best-effort** and can never satisfy `delivery_guarantee =
enforced`; only the file sink keeps that guarantee. The queue in front of a
network sink (`internal/event/sinkqueue`) is bounded in entries and bytes:

- a best-effort producer is never blocked; when the queue is full the oldest
  entries are dropped and counted (`Dropped`), and a batch whose retries are
  exhausted is dropped and counted;
- an `enforced` queue instead returns `ErrQueueFull` and becomes permanently
  failed when retries are exhausted, so the caller can stop rather than lose
  audit events silently (this mode is not used for network sinks);
- `Close` returns an error wrapping `ErrDropped` when anything was ever lost.

## Configuration rules and examples

`internal/event` parses `type = "http"`, `type = "syslog"` and `type = "otlp"` with an
`http { ... }`, `syslog { ... }` or `otlp { ... }` block and validates it strictly
(`sink_network_config.go`, `sink_otlp_config.go`).
The rules it applies:

- `http`: `url` (https only, no userinfo), `token` as `env://NAME` or an
  absolute `file://` reference (inline tokens refused), `format` of `hec` or
  `json`;
- `syslog`: `address` as `host:port`; `network` defaults to `tls`; `tcp` and
  `udp` need `insecure_plaintext = true`; `ca_file`, `client_cert_file` and
  `client_key_file` are absolute `file://` references, valid only with `tls`;
- `otlp`: `url` (https only, no userinfo or fragment); `headers` as a map of
  header name (`[A-Za-z0-9-]+`, at most 16 headers) to a secret reference, with
  inline values refused; `batch_size` from 1 to 1000 (default 100); `timeout`
  from `1s` to `1m` (default `10s`); `delivery_guarantee` best-effort only.
- both `http` and `syslog`: `allow_private_cidrs` is the explicit per-sink allow-list for private
  destinations (default empty; `0.0.0.0/0` and `::/0` refused),
  `delivery_guarantee = enforced` refused, unknown keys such as `skip_verify`
  fail the load, and errors never contain the URL, address or secret
  reference.

Example:

```hcl
events {
  sink {
    name        = "otlp-collector"
    event_types = ["audit"]
    format      = "cloudevents-json"
    type        = "otlp"
    otlp {
      url        = "https://otel-collector.example.com:4318"
      headers    = { "Authorization" = "env://OTLP_TOKEN" }
      batch_size = 100
      timeout    = "10s"
    }
  }
}
```

Delivery is best-effort: entries still queued when the process is killed
(rather than shut down normally) are lost.
