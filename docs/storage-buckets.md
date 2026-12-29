# Storage buckets

A storage bucket tells hadd where an object store is and which key to use with
it. It is where session recordings will go.

**Nothing records into a storage bucket yet.** You can create and manage them,
and that is all. See [the design](rfc/ssh-session-recording.md).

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
