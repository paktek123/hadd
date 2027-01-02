# SSH session recording

A worker can record the `ssh` sessions of a target whose credential it injects,
and upload each recording to a [storage bucket](storage-buckets.md). You find a
recording with the CLI, the API, the Go SDK or the web UI, and play back its
terminal output as an asciicast. A session that has to be recorded is refused
rather than run unrecorded.

## Business case

Administrative SSH access is where a single person can change or read the most,
and a connection record alone only says who connected and when. Without the
session itself, teams reconstruct what happened from shell history and server
logs, which the person at the keyboard may be able to edit or delete.

Recording on the worker keeps that evidence away from the target host and from
the user's machine:

- **Security and incident response teams** replay what was shown on screen.
- **Compliance teams and auditors** get evidence for controls that ask for
  privileged access to be recorded and reviewable, such as those in SOC 2, ISO
  27001 or PCI DSS programmes. This supports such a control; it does not by
  itself make an organisation compliant.
- **Platform and SRE teams** review a change after an outage and hand over
  knowledge of how it was fixed.
- **Engineering managers** can allow contractors and new staff onto production
  with a record of what they did.

## What an organisation uses it for

1. **Incident review.** A responder finds the recording of the session that ran
   during an outage, downloads it and replays the commands and their output.
2. **Audit sample.** An auditor asks for evidence of privileged sessions. A
   reviewer lists the recordings of a scope and hands over the ones sampled.
3. **Vendor access.** A small company lets a vendor into one server. Every
   session is recorded, and the owner watches the download afterwards.
4. **Supervised changes.** A team requires a moderator on a sensitive target, so
   a second person watches the session as it runs (see
   [live sessions](live-sessions.md)).
5. **Onboarding.** A senior engineer reviews a new colleague's first production
   session and comments on it.
6. **Leaver or suspected misuse.** Security lists the recordings, reads who and
   what each was for, and replays the relevant ones.

## What you need

1. A [storage bucket](storage-buckets.md). Its `worker_filter` has to match the
   workers that record, and its `endpoint_url`, if it has one, has to be listed
   on the controllers.
2. On each such worker, a directory for recordings that are in progress and a
   KMS key with the purpose `bsr`:

   ```hcl
   worker {
     # ...
     recording_storage_path = "/var/lib/hadd/recordings"
   }

   kms "aead" {
     purpose   = "bsr"
     aead_type = "aes-gcm"
     key       = "<base64 key>"
     key_id    = "bsr"
   }
   ```

   The `bsr` key protects the keys of each recording. Keep it: a recording can
   not be read without it. In production use a KMS service instead of `aead`.
3. An `ssh` target with a host key policy and one injected application
   credential source, set up as in
   [SSH credential injection](ssh-credential-injection.md).

## Turn it on

Upgrade all controllers, then all workers, before you turn recording on.
Updating a target needs the `update` action on it, for example
`ids=<target id>;type=target;actions=read,update`.

```bash
hadd targets update ssh -id <target id> \
  -enable-session-recording=true \
  -storage-bucket-id <storage bucket id>
```

Both settings are given by update, not when the target is created. In the API
they are the target attributes `enable_session_recording` and
`storage_bucket_id`:

```bash
curl -X PATCH "$HADD_ADDR/v1/targets/<target id>" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"version": <version>, "attributes": {"enable_session_recording": true, "storage_bucket_id": "<storage bucket id>"}}'
```

With the Go SDK (`api/targets`):

```go
_, err := targets.NewClient(client).Update(ctx, targetId, 0,
	targets.WithAutomaticVersioning(true),
	targets.WithSshTargetEnableSessionRecording(true),
	targets.WithSshTargetStorageBucketId(bucketId))
```

### Change or stop recording

While a target records, its storage bucket, host key policy and injected
credential source can be replaced but not removed. To move new recordings to
another bucket:

```bash
hadd targets update ssh -id <target id> -storage-bucket-id <other bucket id>
```

To stop recording:

```bash
hadd targets update ssh -id <target id> -enable-session-recording=false
```

This also applies to sessions that are already authorized: connections they
open afterwards are not recorded. A connection that is already open goes on
being recorded.

### Require a moderator

Only a target that records can require a moderator:

```bash
hadd targets update ssh -id <target id> -require-moderator=true
```

See [live sessions](live-sessions.md) for watching and moderating.

## Record and review a session

1. Create the bucket, as in [storage buckets](storage-buckets.md), and prepare
   the workers as under [What you need](#what-you-need).
2. Turn recording on (above). The command prints the target with its attributes.
3. A user connects and works as usual:

   ```bash
   hadd connect ssh -target-id <target id>
   ```

4. After the session ends, list the recordings of the project or above it:

   ```bash
   hadd session-recordings list -scope-id global -recursive
   ```

   Each entry shows the recording's id (`sr_...`), session id, storage bucket
   id, times and state.

5. Read one:

   ```bash
   hadd session-recordings read -id <session recording id>
   ```

   The output includes, among other fields, `ID`, `Session ID`,
   `Storage Bucket ID`, `Bytes Up`, `Bytes Down`, `Start Time`, `End Time`,
   `Type`, `State` and `Masking Rule Sets`. Add `-format json` for scripts.

6. Download and play it (below).

### States

| State | Meaning |
| --- | --- |
| `started` | the worker has not yet reported a verified upload |
| `available` | the upload was verified; the recording can be downloaded |
| `unknown` | something went wrong; the record has error details |

A report that never arrives leaves a recording `started`, so look in the bucket
before you conclude that it is missing.

## Play back a recording

Download a recording as an [asciicast](https://docs.asciinema.org/) and play it
with `asciinema`:

```bash
hadd session-recordings download -id <session recording id> -output session.cast
asciinema play session.cast
```

The id of the recorded session works too. The flags of `download` are:

| Flag | Default | Meaning |
| --- | --- | --- |
| `-id` | required | recording id or session id |
| `-output`, `-o` | `<id>.cast` | file to write; `-` for standard output |
| `-no-clobber`, `-nc` | `false` | do not overwrite an existing file |
| `-mime-type`, `-mt` | `application/x-asciicast` | the only type an `ssh` recording downloads as; for other protocols see [RDP credential injection](rdp-credential-injection.md) |

Pipe it to another tool, or refuse to overwrite a file:

```bash
hadd session-recordings download -id <session recording id> -output - | head -n 1
hadd session-recordings download -id <session recording id> -output session.cast -nc
```

The same calls in the API:

```bash
curl -H "Authorization: Bearer <token>" \
  "$HADD_ADDR/v1/session-recordings?scope_id=global&recursive=true"
curl -H "Authorization: Bearer <token>" \
  "$HADD_ADDR/v1/session-recordings/<session recording id>"
curl -H "Authorization: Bearer <token>" -H "Accept: application/x-asciicast" \
  -o session.cast \
  "$HADD_ADDR/v1/session-recordings/<session recording id>:download?mime_type=application/x-asciicast"
```

And with the Go SDK (`api/sessionrecordings`):

```go
c := sessionrecordings.NewClient(client)
list, err := c.List(ctx, "global", sessionrecordings.WithRecursive(true))
one, err := c.Read(ctx, recordingId)
body, err := c.Download(ctx, recordingId) // asciicast; close body when done
```

The web UI lists recordings and plays and downloads them.

### Grants

| Task | Grant |
| --- | --- |
| list and read | `ids=*;type=session-recording;actions=list,read` |
| also download | `ids=*;type=session-recording;actions=list,read,download` |

A grant with `actions=*` on session recordings includes `download`, so check
your existing grants.

The controller reads the recording from the storage bucket, so every controller
needs:

- the same `kms` block with the purpose `bsr` as the workers;
- the storage plugin of the bucket enabled, and a custom `endpoint_url` listed,
  as for any other use of the bucket.

Each object the download reads is checked against the recording's signatures
before anything is sent. The download is refused when one of them was changed or
is missing. Objects that the download does not read are not checked.

The file holds the terminal output of the session's shells and commands, in
time order; channels that were open at the same time are interleaved. File
transfers over SFTP and port forwards are not in it.

## Masking

In a recorded session, what the target sends back is masked with the built-in
detectors, even with no masking rule set. The recording holds that output as the
user sees it, masked. See [data masking](masking-and-guardrails.md).

A recording also says which masking rule sets its session was given, in
`masking_rule_set_hashes` in the API and SDK and as **Masking Rule Sets** in
`hadd session-recordings read`:

| Value | CLI shows | Meaning |
| --- | --- | --- |
| a hash | the hash | that rule set was given to a worker |
| an empty string | `none` | a worker was given no masking rule set; the built-in detectors still apply |
| several values | each of them | the rules differed during the session |
| no value | `unknown` | it is not known, for example for an older recording |

The web UI shows the same values on the recording's page.

**What the user sends is recorded without masking.** This includes everything
typed, passwords among it, the command of `ssh host command` and environment
variables. Anyone who can read a recording can read them.

## Encryption

The channel data of a recording (what is typed and what is shown) and its SSH
requests, such as the command of `ssh host command` and environment variables,
are encrypted with AES-256-GCM before the worker writes them, both in the
recording directory and in the storage bucket. The key is made for each
recording and is stored only wrapped by the `bsr` key. A worker without that
key does not record, and a reader without it gets no data.

The other files of a recording are not encrypted. They hold what describes it,
such as the user, the target, the worker, the ids and names of the credentials
(not their secrets), times, byte counts and the name of a requested subsystem.

Only recordings made by a worker with this encryption are encrypted. Older
ones are not, and are not changed. They are read as before. A release without
this encryption cannot read the newer recordings, so upgrade whatever reads
recordings before the workers.

## Configuration reference

| Key | Where | Type, default | Example |
| --- | --- | --- | --- |
| `recording_storage_path` | worker `worker` block | directory, none; without it the worker does not record | `/var/lib/hadd/recordings` |
| `kms` with `purpose = "bsr"` | worker and controller | KMS block, none | `aead` or a KMS service |
| `storage_bucket_allowed_endpoints` | `controller` block | list of URLs, empty; see [storage buckets](storage-buckets.md) | `["https://s3.example.com"]` |
| `enable_session_recording` | `ssh` target | boolean, `false` | `true` |
| `storage_bucket_id` | `ssh` target | id, empty; required while recording | `sb_1234567890` |
| `require_moderator` | `ssh` target | boolean, `false`; needs recording | `true` |

A worker reserves 256 MiB of its recording directory for each recorded session,
out of 10 GiB in total for `ssh` recording scratch data. Neither figure is
configurable.

## Security and audit

- Recording is enforced by the worker: a session that has to be recorded is
  refused when it cannot be, and a recording that fails while a session runs
  ends the session.
- Channel data and SSH requests are encrypted (see [Encryption](#encryption)),
  and downloads are checked against signatures.
- Controller events about a failed download carry the
  `session_recording_id`, not recorded content or storage keys.
- A recording holds what the user typed without masking. Restrict
  `download` as you would access to the hosts.

## What is refused

A session that should be recorded is refused, not run unrecorded, when:

- its worker cannot record, for example a worker from an earlier release or one
  without `recording_storage_path` or a `bsr` key;
- its worker does not match the bucket's worker filter, or cannot write to the
  bucket;
- its connections are spread over more than one worker;
- it has no injected credential.

### Target settings that are refused

| You try to | Error on the field |
| --- | --- |
| create a target with recording on | `Add an injected application credential source to the target, then enable session recording with an update.` |
| create a target with a storage bucket | `Set the storage bucket with the update that enables session recording.` |
| create a target requiring a moderator | `Enable session recording with an update, then require a moderator.` |
| enable without a bucket | `A storage bucket is required while sessions are recorded.` |
| set a bucket on a target that does not record | `A storage bucket can only be set on a target that records sessions.` |
| enable without one injected credential source | `Session recording needs one injected application credential source.` |
| enable without a host key policy | `Session recording needs a host key policy.` |
| require a moderator without recording | `Only a target that records sessions can require a moderator.` |
| remove the injected source while recording | `Disable session recording before removing the injected credential source.` |

### Downloads that are refused

| Cause | Message |
| --- | --- |
| upload not verified | `The recording has not been uploaded and verified, so it cannot be downloaded.` |
| the session ran no shell or command | `The recording has no terminal output: the session ran no shell or command.` |
| changed or missing object | `The recording could not be read and verified.` |
| bucket not usable | `The storage bucket of the recording cannot be read.` |
| session not known | `The session of this recording is not known, so it cannot be downloaded.` |
| another format asked for | `The recording of an ssh target downloads as application/x-asciicast.` |

A recording made before downloads were added can be downloaded only if its
session had not yet been deleted when the controllers were upgraded. Terminated
sessions are deleted after about an hour.

## Limits

- A recorded session carries one connection. A later one is refused.
- Only recordings of `ssh` targets download as asciicast.
- `hadd session-recordings export`, `delete`, `reapply-storage-policy` and
  `video/webm` downloads are not supported; the controller answers
  `Unimplemented`.
- Recording is tested against a test storage plugin, not yet against Amazon S3
  or an S3-compatible server.
