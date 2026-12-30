# SSH session recording

A worker can record the `ssh` sessions of a target whose credential it injects,
and upload each recording to a [storage bucket](storage-buckets.md).

Before you rely on it:

- There is no playback or download yet
  ([#14](https://github.com/paktek123/hadd/issues/14)).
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

## Masking

A recorded session is masked with the built-in detectors, even with no masking
rule set. The recording holds only the masked output, which is also what the
user sees. See [data masking](masking-and-guardrails.md).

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
