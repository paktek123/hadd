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

| Secret | Meaning |
| --- | --- |
| `access_key_id`, `secret_access_key` | Static keys, set together. |

A catalog needs `role_arn` or static keys. With a role and no keys, the role is
assumed using the credentials of the controller or worker that runs the plugin.
Keys are not rotated by the plugin.

```sh
hadd host-catalogs create plugin -scope-id p_1234567890 -plugin-name awsrds \
  -attr region=eu-west-1 -attr role_arn=arn:aws:iam::123456789012:role/rds-list
```

## The role

The plugin assumes a role with the external id `hadd:` followed by the id of
the catalog's project, such as `hadd:p_1234567890`. It cannot be set or
changed by whoever creates the catalog.

**The trust policy of the role must require that external id.** The plugin
sends it, but only AWS can check it: a role whose trust policy has no such
condition can be assumed from a catalog in any project.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111111111111:role/hadd-controller" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": { "sts:ExternalId": "hadd:p_1234567890" }
      }
    }
  ]
}
```

`Principal` is the identity of the controller or worker that runs the plugin,
or the user of the static keys. Use `StringEquals` with whole values; a
wildcard such as `hadd:*` admits every project. For several projects, list each
id.

**Give the role the two RDS actions above and nothing else.** The separate
`aws` host and storage plugins let a catalog or bucket creator choose any
external id, including this one, and use the same controller or worker
credentials. The external id does not stop them. A role that holds only these
two actions is of no use to those plugins.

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

## Web UI

In a project, create a host catalog, choose **Dynamic** and then **AWS RDS**.
The form asks for the region and a role ARN or access keys. Its host sets have
the resource types, engines and tags fields.

