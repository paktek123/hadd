# RFC: SCIM provisioning

Status: Approved for building by the owner on 2026-12-27 (see the decision on
#40). Where the security reviewer's safeguards on #40 differ from this
design, the safeguards win. Nothing may accept a setting that is not yet
enforced.  
Tracking: epic #40, issue #41

## Summary

An identity provider creates, updates and deactivates users and groups in hadd
over SCIM 2.0 (RFC 7643 and 7644).

## Mapping

| SCIM | hadd |
| --- | --- |
| `User` | one `iam` user with one account on a chosen OIDC or LDAP auth method |
| `userName` | the value matched against the account's login subject or name |
| `externalId` | stored with the link and unique per provisioning source |
| `displayName` | full name of the account |
| `active` | whether the user may authenticate and use sessions |
| `Group` | one `iam` group, owned by the provisioning source |
| `members` | group members, only users owned by the same source |

The hadd user is named after `userName`, not `displayName`: user names are
unique in a scope and people can share a display name. A `userName` that another
user of the scope already has as its name is refused with 409 `uniqueness`. The
display name is kept as the account's full name, which a later sign-in replaces
with the name the identity provider sends then.

A provisioning source belongs to one scope and one auth method. It can change
only the users and groups it created. It cannot adopt an existing user by
matching a name or an email address: that would let the identity provider take
over a locally managed account. Linking an existing user is an explicit
administrator action.

The same holds for accounts. Creating a `User` creates its account. If the auth
method already has an account for that login name or subject, the request is
refused with 409 `uniqueness` and nothing is linked.

A provisioned group gets no grants by itself. An administrator adds it to roles.

## Deactivation

`DELETE` of a user also removes it from the groups the source manages.

`active: false` and `DELETE` take effect in one transaction:

- the user's auth tokens are revoked;
- the user's sessions are cancelled;
- new authentication for the user is refused.

The response is success only when all three are stored. Deactivation keeps the
user so that audit records still resolve. `DELETE` removes the link and
deactivates; it does not remove the hadd user. The deactivated state is stored
on the user, not on the link, so removing the link does not lift it, and the
identity provider cannot reactivate the user by creating it again.

## Tokens

One or more bearer tokens per source: 256 random bits, stored as a hash,
compared in constant time, shown once, with an expiry and immediate revocation.
A token works only on the SCIM path and only for its source. Creating and
revoking needs a grant on the auth method and is audited.

## API shape

`/scim/v2/{source id}/Users`, `/Groups` and `/ServiceProviderConfig`, on the API
listener. Supported: create, read, replace, patch, delete and list with paging
and the filters `userName eq`, `externalId eq` and, for groups,
`displayName eq`.

The controller serves these paths only when `scim_public_url` is set in its
`controller` block, to the https address at which identity providers reach the
API listener, with no path: `scim_public_url = "https://hadd.example.com"`. Any
other value stops the controller from starting.

Tokens are managed on the auth method with the `create-scim-token`,
`list-scim-tokens` and `revoke-scim-token` actions, which a grant must name. The
first token creates the source, one per auth method. See
[SCIM provisioning](../scim.md). Requests are rate limited per client address
and in total.

## Errors and idempotency

| Case | Answer |
| --- | --- |
| Missing or bad token, or unknown source | 401, the same body for both |
| Object of another source, or unknown id | 404 |
| Create with an `externalId` or `userName` already in use | 409 `uniqueness` |
| Unsupported filter | 400 `invalidFilter` |
| Unsupported patch operation or path | 400 `invalidPath`, nothing applied |
| Deactivating an inactive user, or removing an absent member | success, no change |

A patch is applied completely or not at all, with one exception: a request that
sets `active` to `false` deactivates the user even if the rest of it is
refused. Nothing in a request may hold up removing access.

## Audit

One event per change with the source id, token id, object id and the names of
the changed attributes. No tokens and no attribute values.

## Order of work

1. Parsers and token library (#42; under `internal/scim`, merged and not
   wired).
2. Migration and repository for sources, tokens and links.
3. Deactivation enforcement in authentication and sessions.
4. The endpoint (#42, #43), then token management (#44).
