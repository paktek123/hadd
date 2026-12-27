# AWS RDS host catalog plugin

The `awsrds` host plugin lists AWS RDS database instances and clusters as
hosts. It is built with the other host plugins and registered by the controller
under the name `awsrds`.

## Permissions

It calls two actions, so the role or user needs only:

* `rds:DescribeDBInstances`
* `rds:DescribeDBClusters`

## Catalog

| Attribute | Meaning |
| --- | --- |
| `region` | Required. |
| `role_arn` | IAM role to assume. Preferred. |
| `role_external_id` | External id for the role. Needs `role_arn`. |

| Secret | Meaning |
| --- | --- |
| `access_key_id`, `secret_access_key` | Static keys, set together. |

A catalog needs `role_arn` or static keys. With a role and no keys, the role is
assumed using the credentials of the controller or worker that runs the plugin.
Anyone who may create host catalogs can then name any role that trusts those
credentials, so keep that trust narrow and require an external id. Keys are not
rotated by the plugin.

```sh
boundary host-catalogs create plugin -scope-id <project> -plugin-name awsrds \
  -attr region=eu-west-1 -attr role_arn=arn:aws:iam::123456789012:role/rds-list
```

## Host sets

All filters are optional and must all match.

| Attribute | Meaning |
| --- | --- |
| `resource_types` | `instance`, `cluster` or both (the default). |
| `engines` | Engine names, such as `postgres` or `aurora-mysql`. |
| `tags` | `key=value` pairs that must all be present. |

## Hosts

The address of a host is the DNS name of the instance endpoint, or the writer
endpoint of a cluster. Reader endpoints are not listed. Hosts have no port:
set the target's default port. The port is shown in the host description.

A listing that fails part way returns an error, and the hosts found before are
kept.
