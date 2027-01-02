# Storage buckets

A storage bucket tells hadd where an object store is and which key to use with
it. It is where [SSH session recordings](ssh-session-recording.md) and
[RDP session recordings](rdp-credential-injection.md#session-recording) go.

## Business case

A recording is only useful if it is kept somewhere the recorded person can not
edit and an operator can back up, restrict and expire. A storage bucket keeps
recordings in an object store you already run, under your retention and access
rules, and hadd holds the key so that users never need one.

* **Security and compliance teams** keep session evidence in a store they
  control. This supports activity-review and evidence-retention controls; it
  does not by itself make you compliant with any standard.
* **Platform teams** manage one key per bucket and can keep regions or
  organisations apart.
* **Auditors** get recordings through hadd permissions, not bucket access.

## What an organisation uses it for

1. **First recording setup.** A small team creates one bucket in `global` and
   points its `ssh` targets at it.
2. **Data residency.** A company creates one bucket per region and sets a
   worker filter, so that only workers in that region get each key.
3. **Separate organisations.** A provider creates a bucket in each org, so one
   customer's targets can not use another's.
4. **An on-premises store.** A team without AWS lists its S3-compatible
   endpoint in the controller configuration and creates a bucket on it.
5. **Key hygiene.** With rotation on, the key typed during setup stops working
   as soon as the bucket is accepted.
6. **Responding to a leaked key.** An administrator sends a new pair with
   `storage-buckets update`.

## Before you start

- A storage bucket lives in the `global` scope or in an org, not in a project.
- The controller uses the `aws` plugin, which also works with S3-compatible
  stores. Other storage plugins are refused, and so is `aws` when the controller
  runs without its plugins.
- You need a static access key: `access_key_id` and `secret_access_key`.
  `role_arn` is not supported.
- A grant for it looks like `ids=*;type=storage-bucket;actions=*`.

## Which worker gets the key

`worker_filter` decides which workers may be given the bucket's key. The
controller gives it only to the worker that holds all of a recorded session's
connections, and only while that worker matches the filter. A session spread
over several workers gets no key. A report that the bucket can not be written
also stops it. Without a report, the worker tests the bucket itself before it
connects to the target.

## The controller connects to the endpoint you give

The controller itself calls the store when you create a bucket, or change its
keys or attributes. It does not go through a worker, whatever the bucket's
worker filter says. Changing the name, description or worker filter does not
call the plugin. Deleting a bucket makes no call to the endpoint: if the plugin
replaced the key, it deletes that key through AWS IAM.

Anyone who may create or update a storage bucket chooses its `endpoint_url`, so
the controller only calls the addresses the operator lists in its configuration
file:

```hcl
controller {
  name = "controller-1"
  # ...
  storage_bucket_allowed_endpoints = ["https://s3.example.com", "http://10.20.0.5:9000"]
}
```

With no list, every `endpoint_url` is refused. A bucket without one uses the AWS
endpoints, which need no entry. There is no API or database setting for this.
Set the same list on every controller, and restart it to apply a change.

- An entry is `http://host[:port]` or `https://host[:port]`, with no path or
  wildcard. The controller does not start with any other value.
- The scheme, host and port have to match. A host name is compared as text, not
  by the addresses it resolves to, so list only hosts you control. An
  `endpoint_url` with a path is refused.
- A listed store can redirect a request to another address (HTTP 307 or 308).
- A bucket whose address is not listed can still be moved to a listed one, or
  deleted.
- Workers follow the same list: the controller does not give a worker the key
  of a bucket whose `endpoint_url` is not listed, so a recorded session on it is
  refused. The controller logs why. A worker then connects to the store itself,
  so the notes on host names and redirects apply to it too.

## Create a bucket

Pass the keys through the environment or a file, so that they stay out of your
shell history:

```bash
hadd storage-buckets create \
  -scope-id=global \
  -plugin-name=aws \
  -name=recordings \
  -bucket-name=my-recordings \
  -worker-filter='"recorder" in "/tags/type"' \
  -attr region=eu-west-1 \
  -secret access_key_id=env://AWS_ACCESS_KEY_ID \
  -secret secret_access_key=env://AWS_SECRET_ACCESS_KEY
```

`-scope-id`, `-bucket-name`, `-worker-filter`, a plugin, a region and both keys
are required. `-bucket-prefix` is optional. The plugin, bucket name and prefix
can not be changed later.

To accept the bucket, the plugin writes a test object, reads it, lists it and
deletes it, so the key needs permission for all four.

**A refused create can leave the key you gave deleted.** The plugin replaces the
key before it runs this test (see [Key rotation](#key-rotation)). For a first
attempt, add `-bool-attr disable_credential_rotation=true`: your key is then
kept, whether or not the bucket is accepted.

| Attribute | Meaning |
|---|---|
| `region` | Required. |
| `endpoint_url` | The address of an S3-compatible store. It has to be listed, see above. |
| `disable_credential_rotation` | `true` keeps the key you gave. See below. |
| `dual_stack` | `true` uses the store's IPv4 and IPv6 endpoints. |

For an S3-compatible store that the controller lists, add for example
`-attr endpoint_url=https://s3.example.com` and, because such stores usually
have no AWS IAM, `-bool-attr disable_credential_rotation=true`.

The API takes the same values:

```bash
curl -X POST "$HADD_ADDR/v1/storage-buckets?plugin_name=aws" \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"scope_id": "global", "name": "recordings",
       "bucket_name": "my-recordings",
       "worker_filter": "\"recorder\" in \"/tags/type\"",
       "attributes": {"region": "eu-west-1"},
       "secrets": {"access_key_id": "<id>", "secret_access_key": "<secret>"}}'
```

Then use the bucket on a target that has an injected credential:

```bash
hadd targets update ssh -id tssh_1234567890 \
  -enable-session-recording=true -storage-bucket-id sb_1234567890
```

## Key rotation

Unless `disable_credential_rotation` is `true`, the plugin replaces your access
key with a new one that only hadd holds. The key's IAM user needs permission to
manage its own access keys.

- The key you gave stops working.
- Deleting the bucket then deletes the new key at AWS.
- If a request fails after the key was replaced, the new key can be lost. This
  happens when the access test fails, when the name is taken, or when someone
  else changed the bucket first. Make a new key in AWS and send it again.
- An update can do this too. New keys that you send are tested before anything
  is replaced, but the plugin then rotates them and tests again. Turning
  rotation on for an existing bucket also rotates the key before the test.
- Once the key has been rotated, you can turn rotation off only by sending a new
  key pair in the same update.

## What the worker filter protects against

`worker_filter` guards against placement mistakes, not against a hostile
worker. A worker's tags come from its own configuration, so anyone who controls
an enrolled worker can make it match. Enrol only workers you trust with the
bucket's key.

The controller gives the key only over the worker's own connection to it. A
worker that reaches the controller through another worker gets no key, so a
recorded session on it is refused.

The controller checks a worker certificate's key id against its own key.

The controller also checks that a worker's call comes from the worker it names.
See [worker identity](worker-identity.md).

## Read, change and delete

```bash
hadd storage-buckets list -scope-id=global -recursive
hadd storage-buckets read -id=sb_1234567890
hadd storage-buckets update -id=sb_1234567890 -description="SSH recordings"
hadd storage-buckets update -id=sb_1234567890 \
  -secret access_key_id=env://AWS_ACCESS_KEY_ID \
  -secret secret_access_key=env://AWS_SECRET_ACCESS_KEY
hadd storage-buckets delete -id=sb_1234567890
```

A new key has to be sent as a pair. `-attr <key>=null` removes an attribute. The
keys are never returned: a read shows only an HMAC of the stored secret, which
changes when the key does.

A bucket that a target or a session recording uses can not be deleted. The
plugin has to accept a delete: if it replaced the key and that key no longer
works at AWS, the delete is refused.

## Configuration reference

| Key | Where | Default | Limits | Example |
|---|---|---|---|---|
| `storage_bucket_allowed_endpoints` | controller configuration | empty: every `endpoint_url` is refused | `http` or `https` scheme, host and optional port | `["https://s3.example.com"]` |
| `scope_id` | bucket | none | `global` or an org | `global` |
| `bucket_name` | bucket | none | fixed after create | `my-recordings` |
| `bucket_prefix` | bucket | none | fixed after create | `hadd/` |
| `worker_filter` | bucket | none | required | `"recorder" in "/tags/type"` |
| `attributes.region` | bucket | none | required | `eu-west-1` |
| `attributes.endpoint_url` | bucket | AWS endpoints | listed, no path | `https://s3.example.com` |
| `attributes.disable_credential_rotation` | bucket | `false` | boolean | `true` |
| `attributes.dual_stack` | bucket | `false` | boolean | `true` |

## Security and audit

* The keys are encrypted in the database and never returned; a read shows an
  HMAC of the secret.
* A worker gets a bucket's key only for a session it must record, and only while
  it matches the worker filter.
* Creating, changing and deleting a bucket are API requests and appear in the
  controller's audit events.
