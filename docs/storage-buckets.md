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

## The controller connects to the endpoint you give

The controller itself calls the store when you create, change or delete a
bucket. It does not go through a worker, whatever the bucket's worker filter
says.

It connects to the `endpoint_url` of the bucket, and **hadd does not restrict
that address**. Anyone who may create or update a storage bucket can make the
controller send requests to any host and port it can reach, including private
and internal ones. Grant `create` and `update` on storage buckets only to people
you would trust with that, and limit what the controller can reach on the
network.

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

| Attribute | Meaning |
|---|---|
| `region` | Required. |
| `endpoint_url` | The address of an S3-compatible store. Read the section above. |
| `disable_credential_rotation` | `true` keeps the key you gave. See below. |
| `dual_stack` | `true` uses the store's IPv4 and IPv6 endpoints. |

For an S3-compatible store, add for example
`-attr endpoint_url=https://s3.example.com` and, because such stores usually
have no AWS IAM, `-bool-attr disable_credential_rotation=true`.

## Key rotation

Unless `disable_credential_rotation` is `true`, the plugin replaces your access
key with a new one that only hadd holds. The key's IAM user needs permission to
manage its own access keys.

- The key you gave stops working.
- Deleting the bucket then deletes the new key at AWS.
- If a request fails after the key was replaced, for example because the name is
  taken or someone else changed the bucket first, the new key can be lost. Make
  a new key in AWS and send it again.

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
