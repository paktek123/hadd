# SCIM provisioning

An identity provider can create, update and deactivate hadd users and groups
with SCIM 2.0. Each OIDC or LDAP auth method can be provisioned by one identity
provider. SAML and password auth methods cannot.

This has been tested with requests like the ones identity providers send. It
has not been tried against Okta or Microsoft Entra ID themselves, so check the
result with a test user before you rely on it.

## Business case

Accounts created by hand lag behind the directory: new people wait, and people
who left keep access. With SCIM the identity provider tells hadd who exists, and
deactivating someone there revokes their hadd tokens and cancels their
sessions.

* **Security and identity teams** get offboarding that follows the directory.
* **Administrators** stop creating users and group memberships by hand.
* **Auditors** can see each provisioning change in the audit log. This supports
  joiner, mover and leaver controls; it does not by itself make you compliant
  with any standard.

## What an organisation uses it for

1. **Onboarding.** A new engineer is added to the directory group; the user and
   group membership appear in hadd, which already has roles on the group.
2. **Leaving.** HR disables a person; the identity provider sets `active` to
   `false` and hadd ends their sessions.
3. **Team changes.** Someone moves teams; group membership changes and so does
   what they may connect to.
4. **Only provisioned people.** A company lets only people the directory has
   provisioned sign in, even if the OIDC application is open to more.
5. **Token rotation.** An administrator creates a second token, switches the
   identity provider and revokes the first.
6. **Audit.** A reviewer lists the `scim-change` events for a period.

## Turn it on

Set the https address at which the identity provider reaches the API listener,
with no path, and restart the controller:

```hcl
controller {
  scim_public_url = "https://hadd.example.com"
}
```

Without it no SCIM request is served and no token can be created.

## Allow someone to manage tokens

A SCIM token can create users and accounts, so `actions=*` does not include the
token actions. A grant must name them:

```bash
hadd roles add-grants -id r_1234567890 \
  -grant 'ids=amoidc_1234567890;actions=create-scim-token,list-scim-tokens,revoke-scim-token,update-scim-source'
```

The role's grant scopes must include the scope of the auth method.

## Tokens

```bash
hadd auth-methods create-scim-token -id amoidc_1234567890
hadd auth-methods list-scim-tokens -id amoidc_1234567890
hadd auth-methods revoke-scim-token -id amoidc_1234567890 -token-id scimt_1234567890
```

`create-scim-token` prints the token and the base URL. The token is shown once
and only its digest is stored. It works for 90 days unless you pass
`-lifetime`, at most `8760h` (365 days). To rotate, create a second token, give
it to the identity provider, then revoke the first. A revoked token stops
working at once.

The API has the same actions:

```bash
curl -X POST "$HADD_ADDR/v1/auth-methods/amoidc_1234567890:create-scim-token" \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"lifetime_seconds": 7776000}'

curl "$HADD_ADDR/v1/auth-methods/amoidc_1234567890:list-scim-tokens" \
  -H "Authorization: Bearer <token>"

curl -X POST "$HADD_ADDR/v1/auth-methods/amoidc_1234567890:revoke-scim-token" \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"token_id": "scimt_1234567890"}'
```

There is no command that removes a provisioning source. Revoke its tokens to
stop provisioning. Deleting the auth method removes the source.

In the web UI, the SCIM tab of the auth method does the same. It shows to users
who have these grants.

## Only provisioned users can sign in

Once an auth method has a SCIM source, which the first token creates, **only
the users SCIM provisioned can sign in with it**. Everyone else is refused,
including people who signed in before and administrators. Auth tokens that
already exist keep working until they expire. Before you create the first token
on the auth method you sign in with yourself, make sure you have another way in
or turn the refusal off:

```bash
hadd auth-methods update-scim-source -id amoidc_1234567890 -require-provisioned-users=false
```

`list-scim-tokens` shows whether it is on. It stays on when you revoke every
token. While it is off, a sign-in that does not match the provisioned account
creates a second one, and **deactivating the SCIM user does not stop that
person**. Turning it on refuses such an account at its next sign-in. It does not
delete it or revoke its auth tokens, so look for such accounts and delete them.

## Match SCIM users to the accounts people sign in with

hadd creates an account for each provisioned user from `userName`. Get this
wrong and the sign-in does not match that account. It is refused, or, with the
refusal above turned off, it uses a different account that deactivation does
not reach.

- **LDAP:** `userName` must be the login name. hadd stores it in lower case.
- **OIDC:** `userName` must be the value of the `sub` claim the identity
  provider sends at sign-in, or of the claim you map to it.

The hadd user is named after `userName`. It cannot be changed later, and a name
another user of the scope already has is refused.

After you provision a test user, sign in as that person and check that it works
and that the auth token belongs to the provisioned user.

## What to send

| SCIM attribute | hadd |
| --- | --- |
| `userName` | the account's login name or subject, and the user's name |
| `displayName` | the account's full name |
| `externalId` | stored with the user, unique per source |
| `emails` | the account's email address, at creation only |
| `active` | `false` revokes auth tokens, cancels sessions and refuses new sign-ins |

A change to any other attribute is refused, so remove other attributes from the
identity provider's mapping. Groups take `displayName`, `externalId` and
`members`, and only users the same source created can be members. A
provisioned group has no grants until you add it to a role.

Users that existed before are not adopted. A create for a login name or subject
that already has an account is refused with `409`.

## What the endpoint does and does not do

The endpoint is checked against RFC 7643 and RFC 7644 by
`internal/scim/scimhttp/conformance_test.go`. It serves `ServiceProviderConfig`,
`ResourceTypes`, `Schemas`, `Users` and `Groups`, and takes `attributes` and
`excludedAttributes` on users and groups.

It deliberately does less than the RFC in these places:

- Filters are `eq` on one attribute: `userName` or `externalId` for users,
  `displayName` or `externalId` for groups.
- There is no bulk, sorting, ETag, `/.search` or `/Me`.
- A user `PATCH` cannot remove an attribute, and a `PUT` that leaves
  `displayName`, `externalId` or `active` out keeps the stored value.
- `userName` and `emails` do not change after the user is created. A new
  `userName` is refused; new `emails` in a `PUT` are ignored.
- One user request changes `displayName` or `externalId`, not both, and a group
  `externalId` changes in a request of its own.
- A deleted user is not removed from hadd, so the same `userName` cannot be
  created again until an administrator deletes the hadd user and account.
- `meta.lastModified` follows the hadd user or group. It does not move for
  every change to a user's `displayName`, `externalId` or `active`.

## Configuration reference

| Key | Where | Default | Limits | Example |
|---|---|---|---|---|
| `scim_public_url` | controller configuration | unset: SCIM is off | `https`, no path | `https://hadd.example.com` |
| token lifetime | `create-scim-token -lifetime` | 90 days | at most `8760h` | `720h` |
| `require_provisioned_users` | `update-scim-source` | on | boolean | `false` |

## Okta

1. Add a SCIM application: either your own app integration with SCIM
   provisioning turned on, or Okta's "SCIM 2.0 Test App (Header Auth)".
2. Set the SCIM connector base URL to the base URL from
   `create-scim-token`, the unique identifier field to `userName`, and the
   authentication mode to HTTP Header with the token as the bearer token.
3. Enable creating users, updating attributes, deactivating users and, if you
   want groups, pushing groups.
4. Set the value sent as `userName`. With an OIDC auth method for Okta, `sub`
   is the Okta user ID, so set the application username to
   `user.getInternalProperty("id")`. With LDAP,
   send the login name of the directory.

## Microsoft Entra ID

1. In an enterprise application, set the provisioning mode to automatic.
2. Set Tenant URL to the base URL from `create-scim-token` and Secret Token to
   the token, then test the connection.
3. With an OIDC auth method for Entra, `sub` is different for every
   application and cannot be provisioned. Use the object ID instead: add the
   account claim map `oid=sub` to the auth method **before anyone signs in**,
   and map `objectId` to `userName`:

   ```bash
   hadd auth-methods update oidc -id amoidc_1234567890 \
     -claims-scope profile -account-claim-maps 'oid=sub'
   ```

   Accounts that signed in before the map was added were stored under the old
   `sub` and are not matched.
4. In the attribute mappings keep only the attributes in the table above.

## Limits and audit

Requests with an active token are limited to 3000 in 30 seconds per token.
All other requests are limited to 600 in 30 seconds from one client address and
3000 in 30 seconds in total, so they cannot use up what the identity provider
has. A new token counts as active within 10 seconds. Over a limit, the answer
is `429` with `Retry-After`.
`api_rate_limit` does not change these limits; `api_rate_limit_disable` turns
them off.

Creating, listing and revoking tokens are API requests and appear in the audit
log without the token. Each change a SCIM request makes adds an audit event
whose operation starts with `scim-change` and names the source, the token, the
object and the changed attributes, never their values.
