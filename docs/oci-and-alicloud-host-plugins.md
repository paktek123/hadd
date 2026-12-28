# OCI and Alibaba Cloud host catalogs

The `oci` and `alicloud` host plugins keep the hosts of a host catalog in step
with the virtual machines running in Oracle Cloud Infrastructure (OCI) and
Alibaba Cloud. `oci` lists the Compute instances of one compartment. `alicloud`
lists the ECS instances of one region. Host sets select instances by tag.

## Business case

Addresses that are typed in by hand go stale. A new machine is missing until
somebody adds it, and a released address can be handed to a different machine
while a target still points at it. Platform teams carry that upkeep, and
security teams and auditors cannot say that the list of reachable hosts matches
what is running.

With a host catalog the cloud account is the source of the list. Teams tag a
machine once, and access to it follows. The plugins only read: they never
start, stop or change a resource. Because each catalog signs with its own key,
a project reaches only what the key its owner supplied can read.

## What an organisation uses it for

1. **A new database server.** A developer's platform team launches an instance
   tagged `role=db`. It appears in the `databases` host set at the next sync,
   and the existing target reaches it.
2. **Autoscaled web tier.** A small company's instances come and go. A host set
   tagged `tier=web` follows them, so nobody edits addresses.
3. **Separate environments.** An SRE team keeps one host set for
   `env=staging` and another for `env=prod`, and gives different roles access
   to the target of each.
4. **Incident response.** An on-call engineer tags a suspect machine
   `quarantine=yes`. A host set for that tag makes it reachable only through
   the responders' target.
5. **Access review.** An auditor lists the hosts of each host set and compares
   them with who may use the targets, without console access to the cloud.
6. **Two clouds, one access model.** A large organisation with workloads in
   both clouds gives engineers the same `hadd connect` workflow for each.

## Set up the cloud account

### OCI

Create a user for hadd, add an API signing key to it, and allow its group only
to read:

```
Allow group hadd-discovery to inspect instances in compartment apps
Allow group hadd-discovery to inspect vnic-attachments in compartment apps
Allow group hadd-discovery to read vnics in compartment apps
```

### Alibaba Cloud

Create a RAM user with an access key. The only permission needed to list is
`ecs:DescribeInstances`:

```json
{
  "Version": "1",
  "Statement": [
    { "Effect": "Allow", "Action": "ecs:DescribeInstances", "Resource": "*" }
  ]
}
```

To use a role instead, give the RAM user only `sts:AssumeRole` on that role,
give the role the policy above, and require the project's external id in the
role's trust policy. The id is `hadd:` followed by the id of the catalog's
project. Whoever creates the catalog cannot choose it.

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Principal": { "RAM": ["acs:ram::<account-id>:user/hadd"] },
      "Condition": { "StringEquals": { "sts:ExternalId": "hadd:p_1234567890" } }
    }
  ]
}
```

**The role's trust policy must require the external id.** The plugin sends it,
but only Alibaba Cloud can check it.

## Examples

All commands need a token, for example from `hadd authenticate`.

### Create a catalog

OCI. Put the secrets in a file that only you can read, so that the key does not
end up in your shell history. `oci-secrets.json`:

```json
{
  "tenancy": "ocid1.tenancy.oc1..<tenancy>",
  "user": "ocid1.user.oc1..<user>",
  "fingerprint": "<fingerprint of the API key>",
  "private_key": "<PEM private key, with \n for line breaks>"
}
```

```sh
hadd host-catalogs create plugin -scope-id p_1234567890 -plugin-name oci \
  -name oci-apps \
  -attr region=eu-frankfurt-1 \
  -attr compartment_id=ocid1.compartment.oc1..<compartment> \
  -secrets file://oci-secrets.json
```

For a key protected by a passphrase, add `"passphrase"` to the file.

Alibaba Cloud with access keys, taken from environment variables:

```sh
hadd host-catalogs create plugin -scope-id p_1234567890 -plugin-name alicloud \
  -name ali-apps \
  -attr region=cn-hangzhou \
  -string-secret access_key_id=env://ALICLOUD_ACCESS_KEY_ID \
  -string-secret access_key_secret=env://ALICLOUD_ACCESS_KEY_SECRET
```

Alibaba Cloud with a role. The keys are still required: they are used to assume
the role.

```sh
hadd host-catalogs create plugin -scope-id p_1234567890 -plugin-name alicloud \
  -attr region=ap-southeast-1 \
  -attr role_arn=acs:ram::<account-id>:role/hadd-list \
  -string-secret access_key_id=env://ALICLOUD_ACCESS_KEY_ID \
  -string-secret access_key_secret=env://ALICLOUD_ACCESS_KEY_SECRET
```

A successful create prints the new catalog with its `hcplg_` id and its
attributes. Secrets are not shown.

### Read, list, update and delete a catalog

```sh
hadd host-catalogs list -scope-id p_1234567890
hadd host-catalogs read -id hcplg_1234567890
```

Change an attribute. The stored secrets stay as they are:

```sh
hadd host-catalogs update plugin -id hcplg_1234567890 -attr region=uk-london-1
```

Rotate a key by sending every secret of the new key again:

```sh
hadd host-catalogs update plugin -id hcplg_1234567890 -secrets file://oci-secrets.json
```

```sh
hadd host-catalogs delete -id hcplg_1234567890
```

### Create host sets

With no filter a set holds every running instance the catalog can list:

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name everything
```

OCI, one freeform tag:

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name databases \
  -attr freeform_tags=role=db
```

OCI, a defined tag (written `namespace.key=value`):

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name prod \
  -attr defined_tags=ops.env=prod
```

OCI, several tags, all of which must match:

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name prod-db \
  -attributes '{"freeform_tags":["role=db","team=payments"],"defined_tags":["ops.env=prod"]}'
```

Alibaba Cloud, one tag and then several:

```sh
hadd host-sets create plugin -host-catalog-id hcplg_0987654321 -name web \
  -attr tags=tier=web

hadd host-sets create plugin -host-catalog-id hcplg_0987654321 -name prod-web \
  -attributes '{"tags":["tier=web","env=prod"]}'
```

Choose which address a target uses, and how often the set is synced:

```sh
hadd host-sets create plugin -host-catalog-id hcplg_1234567890 -name private \
  -preferred-endpoint cidr:10.0.0.0/8 -sync-interval 5m
```

```sh
hadd host-sets list -host-catalog-id hcplg_1234567890
hadd host-sets read -id hsplg_1234567890
hadd host-sets update plugin -id hsplg_1234567890 -attr freeform_tags=role=cache
hadd host-sets delete -id hsplg_1234567890
```

### See the hosts and connect

```sh
hadd hosts list -host-catalog-id hcplg_1234567890
```

Each host has the instance's name, its addresses and a description such as
`OCI Compute instance, shape VM.Standard.E4.Flex` or
`Alibaba Cloud ECS instance, type ecs.g7.large`. Its external id is the
instance's OCID or instance id. Add a set to a target as usual:

```sh
hadd targets add-host-sources -id ttcp_1234567890 -host-source hsplg_1234567890
hadd connect -target-id ttcp_1234567890
```

### Permissions in hadd

```sh
hadd roles add-grants -id r_1234567890 \
  -grant "ids=*;type=host-catalog;actions=create,read,update,delete,list" \
  -grant "ids=*;type=host-set;actions=create,read,update,delete,list" \
  -grant "ids=*;type=host;actions=read,list"
```

### API

The CLI flags above map to `POST /v1/host-catalogs` with `type` `plugin`, the
query parameter `plugin_name`, and `attributes` and `secrets` objects, and to
`POST /v1/host-sets` with `host_catalog_id` and `attributes`. Add
`-output-curl-string` to any command to see the request.

### Admin UI

To create a catalog, open a project, choose **Host Catalogs**, then **New**,
select **Dynamic** and pick **OCI** or **Alibaba Cloud**. The form has the same
attributes and secrets as the CLI. To change a secret later, enter all of them
again; empty secret fields keep the stored ones.

A host set form takes **Freeform tags** and **Defined tags** (OCI) or **Tags**
(Alibaba Cloud), one `key=value` per row, with preferred endpoints and the sync
interval. Removing every row removes the filter. Discovered hosts are read-only.

### Refusals

| Cause | Error text |
| --- | --- |
| An attribute or secret that is not listed below | `unknown attribute`, `unknown secret` or `unknown set attribute` |
| Missing or malformed region | `a valid region is required` |
| OCI compartment is not an OCID | `compartment_id must be the OCID of a compartment or tenancy` |
| OCI tenancy or user secret wrong | `the tenancy secret must be a tenancy OCID`, `the user secret must be a user OCID` |
| OCI fingerprint or key wrong | `the fingerprint secret must be an API key fingerprint`, `the private_key secret must be a PEM private key that the passphrase opens` |
| Alibaba Cloud keys missing | `the access_key_id and access_key_secret secrets are required` |
| Alibaba Cloud role malformed, or catalog not in a project | `role_arn is not a RAM role ARN`, `a role can only be assumed for a catalog in a project` |
| Tag filter not written as `key=value` | `tags must be written as key=value` (or `freeform_tags`, `defined_tags`) |
| Defined tag without a namespace | `defined_tags must be written as namespace.key=value` |

A sync that fails reports `cannot list the OCI resources`,
`cannot list the ECS instances` or `cannot create the ... client`, and the
hosts found before are kept. A rejected key or role shows up here, at the first
sync, not when the catalog is created.

## Configuration reference

| Plugin | Key | Kind | Required | Example |
| --- | --- | --- | --- | --- |
| `oci` | `region` | attribute | yes | `eu-frankfurt-1` |
| `oci` | `compartment_id` | attribute | yes | `ocid1.compartment.oc1..<id>` |
| `oci` | `tenancy`, `user`, `fingerprint`, `private_key` | secrets | yes | see above |
| `oci` | `passphrase` | secret | only for an encrypted key | |
| `oci` | `freeform_tags`, `defined_tags` | set attributes, string or list | no | `role=db`, `ops.env=prod` |
| `alicloud` | `region` | attribute | yes | `cn-hangzhou` |
| `alicloud` | `role_arn` | attribute | no | `acs:ram::<account-id>:role/<name>` |
| `alicloud` | `access_key_id`, `access_key_secret` | secrets | yes | |
| `alicloud` | `tags` | set attribute, string or list | no | `env=prod` |

All attributes and secrets are strings unless the table says otherwise, and
have no default.

## Security and audit

* A catalog signs with its own secrets only. The plugins do not use an instance
  principal, an instance RAM role, a configuration file or credentials in the
  environment of the controller or worker.
* Secrets are stored encrypted with the other plugin secrets and are not
  returned by the API.
* Requests are sent over HTTPS to OCI or Alibaba Cloud domains only. Proxy
  settings in the environment are honoured.
* Errors never contain credentials or the text of a cloud error.
* The `alicloud` plugin refuses to make a client while `DEBUG` contains `sdk`,
  because the SDK would print credentials.
* Creating, updating and deleting catalogs and sets are ordinary API requests
  and appear in audit events as such.

## Limits

* Only running instances are listed, from one compartment (OCI, not its
  subcompartments) or one region per catalog.
* A listing that reaches 10,000 instances or, for OCI, 10,000 network
  attachments fails as `too many ... to list`.
* An instance with no address is left out. Hosts have no port: set the default
  port on the target.
* The `oci` plugin sends requests only to `oraclecloud.com`,
  `oraclegovcloud.com`, `oraclegovcloud.uk` and `oraclecloud.eu`. A region in
  any other realm fails at the first sync.
* Keys are not rotated by the plugins.
