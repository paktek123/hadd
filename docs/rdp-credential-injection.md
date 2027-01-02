# RDP credential injection

On an `rdp` target with an injected credential, the worker signs in to the
Windows server with Network Level Authentication (NTLMv2). The user never sees
the password. Sessions of such a target can be recorded and downloaded as
pictures of the screen.

## Business case

Windows administrator and service passwords that people know are hard to take
back: they are reused, written down and left unchanged because changing them
affects everyone. With injection the password stays in hadd or Vault, so access
to a server follows hadd roles.

* **Security teams** stop handing out Windows passwords and can require a
  recent second factor on the target.
* **IT and platform teams** change a password in one place.
* **Auditors** can see who may open a session and, where recording is on, what
  was shown on the screen. This supports access-control and activity-review
  controls; it does not by itself make you compliant with any standard.

## What an organisation uses it for

1. **A shared administrator account.** A small business has one administrator
   password for its file server. It is stored in hadd; two staff get
   `authorize-session` and neither learns it.
2. **Vendor support.** A software vendor needs to fix an application server for
   a day. The administrator grants their user access to that one target and
   removes it the next day. No password has to be changed.
3. **Domain accounts.** A company injects a domain user and password for a pool
   of application servers, and rotates it in one place.
4. **Activity review.** A finance team turns on recording for the server that
   runs payroll. A reviewer downloads a recording as pictures and plays them.
5. **After an incident.** A team suspects misuse. They cancel the session,
   remove the role grant, and download the session's recording.
6. **Step-up for sensitive servers.** A target requires a second factor no
   older than an hour (`-mfa-max-age-seconds 3600`).

## Set up

```bash
hadd targets create rdp -scope-id p_1234567890 -name win \
  -address win.internal.example.com \
  -upstream-ca-certificate file://rdp-ca.pem \
  -upstream-tls-server-name win.internal.example.com

hadd targets add-credential-sources -id trdp_1234567890 \
  -injected-application-credential-source credup_1234567890

hadd connect rdp -target-id trdp_1234567890
```

The credential is one user name and password, with or without a domain, stored
in hadd or read from a Vault generic credential library of type
`username_password` or `username_password_domain`. A target takes one injected
source. Brokered sources can be added next to it.

Store the credential with one of these:

```bash
hadd credentials create username-password -credential-store-id csst_1234567890 \
  -username Administrator -password env://RDP_PASSWORD

hadd credential-libraries create vault-generic \
  -credential-store-id csvlt_1234567890 \
  -vault-path secret/data/windows/app -credential-type username_password_domain
```

Change or remove the injected source:

```bash
hadd targets remove-credential-sources -id trdp_1234567890 \
  -injected-application-credential-source credup_1234567890
```

The user who connects needs `authorize-session`:

```bash
hadd roles add-grants -id r_1234567890 \
  -grant 'ids=trdp_1234567890;actions=read,authorize-session'
```

`hadd connect rdp` starts `mstsc` on Windows and opens an `rdp://` link on
macOS (`-style mstsc` or `-style open`). Use `-exec` to run another client:

```bash
hadd connect rdp -target-id trdp_1234567890 \
  -exec xfreerdp -- '/v:{{boundary.addr}}'
```

The API creates the same target:

```bash
curl -X POST "$HADD_ADDR/v1/targets" \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"type": "rdp", "scope_id": "p_1234567890", "name": "win",
       "address": "win.internal.example.com",
       "attributes": {"ca_certificate": "<PEM>",
                      "tls_server_name": "win.internal.example.com"}}'
```

Set both TLS settings. A session with an injected credential and no CA
certificate or server name is refused. The API attributes are `ca_certificate`
and `tls_server_name`.

## Session recording

A target with an injected credential can record its sessions to a
[storage bucket](storage-buckets.md). The recording holds every packet of the
session, which includes what the user types, passwords among them. It is
encrypted the same way as an
[SSH session recording](ssh-session-recording.md).

A recording can be downloaded as pictures of the screen with a page that plays
them, described below. hadd does not make a video file of it.

The storage bucket and the workers are set up as for
[SSH session recording](ssh-session-recording.md#what-you-need)
(`recording_storage_path` and a `kms` block with the purpose `bsr`). Upgrade all
controllers, then all workers, then turn it on:

```bash
hadd targets update rdp -id <target id> \
  -enable-session-recording=true \
  -storage-bucket-id <storage bucket id>
```

Both settings are given by update, after the injected credential source was
added. While a target records, its storage bucket and injected credential source
can be replaced but not removed.

These updates are refused:

| What was tried | Refusal |
|---|---|
| A storage bucket on a target that does not record | `A storage bucket can only be set on a target that records sessions.` |
| Recording without a bucket | `A storage bucket is required while sessions are recorded.` |
| Recording without one injected source | `Session recording needs one injected application credential source.` |
| A second injected source | `Targets of this type support one injected application credential source.` |
| Removing the source of a recorded target | `Disable session recording before removing the injected credential source.` |

To stop recording:

```bash
hadd targets update rdp -id <target id> -enable-session-recording=false
```

This also applies to sessions that are already authorized: connections they
open afterwards are not recorded.

- A session that can not be recorded is refused before the server is reached,
  and one whose recording can not be written is ended.
- So that a recording can be played back, the worker makes the RDP client ask
  for plain bitmaps: no drawing orders, bulk compression, surface commands (and
  with them RemoteFX and NSCodec) or lossy 32 bit bitmaps. A recorded session can
  use more bandwidth than one that is not recorded. A server that sends
  compressed data, drawing orders, surface commands or another graphics update
  all the same is disconnected. Lossy bitmaps are only declined: the worker does
  not check the bitmap data.
- A session has one recorded connection. A second one, such as a reconnect of
  the RDP client, is refused: authorize a new session.
- It is tested against test doubles of the server and the storage plugin, not
  yet with a real RDP client, server and bucket together.

### Downloading and playing a recording

```bash
hadd session-recordings download -id <session recording id> \
  -mime-type application/zip -output session.zip
```

The zip holds PNG pictures of the screen in time order, each named after its
time from the start of the recording, for example `frame-00002-000012.500s.png`.
Unpack it and open `player.html` in a web browser to play them at the recorded
speed, or faster. The page works without a network connection.

In the web UI, the page of an `rdp` recording offers **Download** for the same
zip to a user who has `download-rdp`.

- Downloading an `rdp` recording has its own action, `download-rdp`, for example
  `ids=*;type=session-recording;actions=download-rdp`. Neither `actions=*` nor
  `download`, which is for `ssh` recordings, includes it.
- The pictures are made from what the server drew. What the user typed, the
  mouse, the clipboard and the other channels are not read. Anything that was
  shown on the screen, secrets included, is in the pictures.
- A picture is taken at most once a second. A recording longer than ten minutes
  has a longer interval, for about 600 pictures, so something shown only briefly
  may not be in them.
- The controller reads recordings with its `bsr` KMS key and decodes the bitmaps
  in a WebAssembly sandbox. It converts two recordings at once, and a conversion
  has to finish within the listener's `max_request_duration` (90 seconds by
  default). A long recording may need more.
- A recording with graphics hadd can not read, such as one made before the
  worker restricted them, is refused as a whole.
- A controller built with plain `go build` has no decoder. `make` and
  `scripts/build.sh` include it.
- **It has not been tried with a recording of a Windows server.**

## Configuration reference

| Key | Type | Default | Limits | Example |
|---|---|---|---|---|
| `attributes.default_port` | number | `3389` | a port | `3389` |
| `attributes.ca_certificate` | PEM string | none | required for injection | `<PEM>` |
| `attributes.tls_server_name` | string | none | required for injection | `win.internal.example.com` |
| `attributes.enable_session_recording` | boolean | `false` | needs one injected source and a bucket | `true` |
| `attributes.storage_bucket_id` | id | none | only while recording | `sb_1234567890` |

## Security and audit

* The password is given to the worker, not to the client.
* The server is verified against the CA certificate and server name of the
  target; there is no option to skip the check.
* Session authorization, cancellation and recording downloads are API requests
  and appear in the controller's audit events like other requests.

## Limits

- It has not been tried against a Windows server, or with `mstsc` or the macOS
  Windows App. FreeRDP 2 and 3 have been tested against the worker with an
  xrdp server, which has no Network Level Authentication.
- The connection from your RDP client to `hadd connect` asks for no password
  and uses no Network Level Authentication. Anyone who can reach that listener
  while the session is open gets the signed-in session. Keep the default
  loopback listener.
- Targets and accounts that forbid NTLM cannot use injection.
- Clipboard, drive, printer and other redirection is removed.
- A recorded session does not download as a video file. It downloads as
  pictures with a player page, see [Session recording](#session-recording).
