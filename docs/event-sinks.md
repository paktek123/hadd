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
   A file sink for the same events still has the full record.

## Examples

Every `sink` block below goes inside an `events { ... }` stanza of the
controller configuration.

**Set `audit_enabled = true` in that stanza.** Without it no audit events are
sent to any sink, whatever `event_types` lists, although the configuration still
loads.

Secrets are references only: `env://NAME` or an absolute `file:///path`.

Splunk HEC:

```hcl
events {
  audit_enabled = true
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

A collector with a certificate from a private authority: add `ca_file` to the
`http` or `otlp` block. Only the authorities in that file are then trusted for
this sink. A file that cannot be read or holds no certificate stops the
controller from starting.

```hcl
http {
  url     = "https://splunk.internal.example.com:8088/services/collector"
  token   = "env://SPLUNK_HEC_TOKEN"
  format  = "hec"
  ca_file = "file:///etc/hadd/siem-ca.pem"
}
```

Datadog logs intake (body is a JSON array, the API key is sent in
`DD-API-KEY`; use the intake URL of your Datadog site):

```hcl
events {
  audit_enabled = true
  sink {
    name        = "datadog"
    event_types = ["audit"]
    format      = "cloudevents-json"
    type        = "http"
    http {
      url    = "https://http-intake.logs.datadoghq.com/api/v2/logs"
      token  = "env://DD_API_KEY"
      format = "datadog"
    }
  }
}
```

A request holds at most 1000 entries and 5 MB, so a larger batch is sent in
several requests. An entry over 5 MB on its own is dropped and counted.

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

A collector reached by address whose certificate names a host:

```hcl
syslog {
  address     = "192.0.2.10:6514"
  server_name = "logs.example.com"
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
| `http` or `otlp` with `format = "hclog-text"` | `http sinks need a JSON format, not hclog-text` (or `otlp sinks ...`; here `invalid parameter` comes after the text) |
| `delivery_guarantee = "enforced"` | `network sinks are best-effort and cannot satisfy delivery_guarantee = enforced` |
| `delivery_guarantee` beside an `http` block instead of inside it | `sink "http": delivery_guarantee must be set inside the "http" block` (likewise for `syslog` and `otlp`) |
| `network = "udp"` without opt-in | `plaintext syslog (tcp, udp) requires insecure_plaintext = true` |
| `ca_file` with `network = "tcp"` and `insecure_plaintext = true` | `tls options require network tls` |
| `client_cert_file` without `client_key_file` | `client_cert_file and client_key_file must be set together` |
| `allow_private_cidrs = ["0.0.0.0/0"]` | `allow_private_cidrs must not contain a wildcard prefix` |
| `otlp` with `batch_size = 5000` | `otlp batch_size must be between 1 and 1000` |
| unknown key such as `skip_verify` | the configuration fails to parse |

End-to-end walk-through (use case 1): add the `events` stanza with the `otlp`
sink from [Recipes](#recipes-datadog-and-elastic), including
`audit_enabled = true`, export `OTLP_AUTHORIZATION` (`Bearer <token>`) in the
controller environment and start the controller. If the variable is unset,
startup fails and no events are sent. With it set, the collector receives one `POST <url>/v1/logs` per batch,
and each event is one log record whose `event.type` attribute is the event type.

## Recipes: Datadog and Elastic

The `http` sink authenticates with `Authorization: Splunk <token>`,
`Authorization: Bearer <token>` or, with `format = "datadog"`, `DD-API-KEY`.
Datadog can be reached directly with that format. To reach Elasticsearch, or to
reach Datadog through a collector, send `otlp`
to an OpenTelemetry Collector that you run and let the collector forward. The
collector needs a TLS certificate the controller trusts, and a publicly
resolvable hostname unless its address is listed in `allow_private_cidrs`:

```hcl
otlp {
  url                 = "https://collector.internal.example.com:4318"
  headers             = { "Authorization" = "env://OTLP_AUTHORIZATION" }
  allow_private_cidrs = ["10.20.0.0/16"]
}
```

In the controller configuration (the same block serves both recipes):

```hcl
events {
  audit_enabled = true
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
| `format` | http | string | required | `hec`, `json` or `datadog` | `hec` |
| `ca_file` | http, otlp, syslog | string | system roots | absolute `file://` PEM file of at most 64 KiB; replaces the system roots; syslog only with `tls` | `file:///etc/hadd/siem-ca.pem` |
| `headers` | otlp | map | empty | at most 16, names `[A-Za-z0-9-]+`, unique ignoring case, not `Host`, `Content-Type`, `Content-Length`, `Transfer-Encoding`, `Trailer` or `Connection`; values are secret references | `{ "Authorization" = "env://OTLP_TOKEN" }` |
| `batch_size` | otlp | int | 100 | 1 to 1000 | `100` |
| `timeout` | otlp | duration | `10s` | `1s` to `1m` | `10s` |
| `network` | syslog | string | `tls` | `tls`, `tcp`, `udp` | `tls` |
| `address` | syslog | string | required | `host:port`, port a number from 1 to 65535 | `logs.example.com:6514` |
| `server_name` | syslog | string | host of `address` | host name, `tls` only; verified in the collector certificate | `logs.example.com` |
| `insecure_plaintext` | syslog | bool | `false` | required for `tcp` and `udp` | `true` |
| `client_cert_file`, `client_key_file` | syslog | string | empty | absolute `file://`, `tls` only | `file:///etc/hadd/log-ca.pem` |
| `allow_private_cidrs` | http, syslog, otlp | list | empty | no `0.0.0.0/0` or `::/0` | `["10.20.0.0/16"]` |
| `delivery_guarantee` | all network sinks (inside the `http`, `syslog` or `otlp` block) | string | best-effort | `enforced` refused; refused outside the block | `best-effort` |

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

### How each transport behaves

| Sink | Behaviour |
|---|---|
| `http` | `https` only, TLS 1.2 or later, no redirects and no proxy from the environment. A request body is at most 8 MiB, so a larger batch is sent in several requests; an entry that is not JSON or is over 8 MiB on its own is dropped. At most 4 KiB of the response is read. The timeout is 10s. With `format = "hec"` the body is one `{"event":<entry>}` object per entry, with the HEC `time` field set from the event `time` when it has one, sent with `Authorization: Splunk <token>`. With `format = "json"` the body is a JSON array of the entries, sent with `Authorization: Bearer <token>`. With `format = "datadog"` the body is the same array, sent with `DD-API-KEY: <token>`, at most 1000 entries and 5 MB per request. The token must be at least 8 printable ASCII bytes. |
| `syslog` | RFC 5424, facility `local0`. For a JSON event the MSGID is the event type and the severity is `error` for `error`, `notice` for `audit` and `info` for `system` and `observation`; other formats use `event` and `info`. One datagram per entry for `udp`; octet-counted frames for `tcp` and `tls`. TLS is version 1.2 or later, with an optional CA file and client certificate (mutual TLS). TLS options on `tcp` or `udp` are refused. Dial and write time out after 5s. |
| `otlp` | Each batch is one `ExportLogsServiceRequest` posted to `<url>/v1/logs`. Each event is one log record: the body is the event JSON, the severity is `ERROR` (number 17) for `error` events and `INFO` (number 9) otherwise, and `event.type` carries the event type. A 5xx, 408 or 429 reply or a transport failure is retried, then the batch is dropped and counted. Other 4xx replies are not retried. |

## Limits

- Network sinks are best-effort and can never satisfy `delivery_guarantee =
  enforced`; entries still queued when the process is killed are lost.
- The queue in front of a network sink is bounded in entries and bytes. When it
  is full the oldest entries are dropped and counted, and the producer is not
  blocked.
- The `http` sink does not retry a 4xx reply other than 408 and 429 (for example
  a rejected token): the batch is dropped and counted at once. Other failures are
  retried first.
- The dropped count of a network sink includes entries that never reached the
  queue, such as a syslog message too large for a UDP datagram, so shutdown
  reports them too.
- While a sink is losing events, the controller or worker writes a warning with
  the count, at most once a minute, when the next event arrives. A `udp` syslog
  message over 2048 bytes is dropped.
- A `tcp` or `tls` syslog message over 64 KiB (65536 bytes, header included) is
  dropped and counted. A large event, such as an audit record of a long list
  response, can exceed it.
- The `otlp` sink leaves out an event larger than 512 KiB and sends the rest of
  the batch; the whole batch is then counted as dropped.
- The `otlp` sink sends a batch of more than 512 KiB as several requests. If a
  later request fails, the retry sends the earlier ones again, so a collector
  can receive duplicates.
- At shutdown the controller or worker waits at most 10 seconds for network
  sinks to drain; the limit is not configurable. What is left is counted as
  dropped and reported as an error.
- `http` and `otlp` sinks send JSON, so `format = "hclog-text"` is refused when
  the configuration loads.
