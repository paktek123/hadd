# SSH session recording

A worker can record the `ssh` sessions of a target whose credential it injects,
and upload each recording to a [storage bucket](storage-buckets.md).

Before you rely on it:

- A recording can be [downloaded](#play-back-a-recording) once it is
  `available`. The web UI plays and downloads it too.
- A recording record is `started` until the worker reports a verified upload,
  and then `available`. A report that never arrives leaves it `started`, so
  look in the bucket before you conclude that a recording is missing.
- It is tested against a test storage plugin, not yet against Amazon S3 or an
  S3-compatible server.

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

```bash
hadd targets update ssh -id <target id> \
  -enable-session-recording=true \
  -storage-bucket-id <storage bucket id>
```

Both settings are given by update, not when the target is created. In the API
they are the target attributes `enable_session_recording` and
`storage_bucket_id`.

While a target records, its storage bucket, host key policy and injected
credential source can be replaced but not removed. To stop recording:

```bash
hadd targets update ssh -id <target id> -enable-session-recording=false
```

This also applies to sessions that are already authorized: connections they
open afterwards are not recorded. A connection that is already open goes on
being recorded.

## Play back a recording

Download a recording as an [asciicast](https://docs.asciinema.org/) and play it
with `asciinema`:

```bash
hadd session-recordings download -id <session recording id> -output session.cast
asciinema play session.cast
```

Only recordings of `ssh` targets can be downloaded. The id of the recorded
session works too. The download needs the `download`
action on the recording, for example the grant
`ids=*;type=session-recording;actions=list,read,download`. A grant with
`actions=*` on session recordings includes `download`, so check your existing
grants.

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
transfers over SFTP and port forwards are not in it. A session that ran no
shell or command has nothing to download.

`hadd session-recordings export` and `video/webm` are not supported.

A recording made before this release can be downloaded only if its session had
not yet been deleted when the controllers were upgraded. Terminated sessions
are deleted after about an hour.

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

Only recordings made by a worker with this encryption
([#1328](https://github.com/paktek123/hadd/pull/1328)) are encrypted. Older
ones are not, and are not changed. They are read as before. A release without this encryption cannot read the newer
recordings, so upgrade whatever reads recordings before the workers.

## What is refused

A session that should be recorded is refused, not run unrecorded, when:

- its worker cannot record, for example a worker from an earlier release or one
  without `recording_storage_path` or a `bsr` key;
- its worker does not match the bucket's worker filter, or cannot write to the
  bucket;
- its connections are spread over more than one worker;
- it has no injected credential.

A recording that fails while a session is running ends the session.

## Limits

- A recorded session carries one connection. A later one is refused.
- A worker reserves 256 MiB of its recording directory for each recorded
  session, out of 10 GiB in total.
