# SAML login

hadd can sign users in with a SAML 2.0 identity provider. You manage SAML auth
methods with the web UI, the API or the CLI, and can give roles to groups the
identity provider knows.

## Business case

A separate password for every tool is one more credential to phish, reset and
forget to remove. With SAML, people sign in to hadd with the account they use
for everything else, and the identity provider's own controls, such as
multi-factor authentication and offboarding, apply at sign-in.

* **Security and identity teams** enforce one sign-in policy.
* **Administrators** stop creating and resetting passwords.
* **Auditors** can trace access to a corporate identity. This supports
  identity and access-control requirements; it does not by itself make you
  compliant with any standard.

A sign-in that already happened keeps its auth token until the token expires, so
revoke tokens when you need someone out at once.

## What an organisation uses it for

1. **Single sign-on for a team.** A small company connects its identity
   provider and makes the method primary. Staff sign in without a new password.
2. **Roles from directory groups.** A larger company maps the `admins` group to
   a managed group and grants it a role, so that joining the group grants
   access at the next sign-in.
3. **Pilot before rollout.** An administrator activates the method as
   `active-private`, tests it, then makes it `active-public`.
4. **Controlled onboarding.** The method is not primary: an administrator links
   each new account to a user before it can sign in.
5. **Offboarding.** Removing a person from the application at the identity
   provider stops new sign-ins.
6. **Audit.** A reviewer finds who signed in through the
   `saml-response-accepted` audit events.

## Set it up

1. Get the metadata XML of your identity provider. It needs one identity
   provider, a signing certificate and an `https` HTTP-Redirect sign-on address.
2. Create the auth method. `-api-url-prefix` is the public `https` address of
   the controller's API.

   ```shell-session
   $ hadd auth-methods create saml -scope-id global -name corp \
       -api-url-prefix https://hadd.example.com \
       -idp-metadata file://metadata.xml
   ```

3. Give your identity provider the `entity_id` and `acs_url` from the output.
   It must send a persistent NameID and sign its assertions.
4. Activate the method.

   ```shell-session
   $ hadd auth-methods change-state saml -id amsaml_1234567890 -state active-private
   ```

The states are `inactive`, `active-private` and `active-public`. Only an
`active-public` method is listed to users who have not signed in.

## Who gets a user

A SAML account signs in only if it belongs to a user.

- If the method is its scope's primary auth method, hadd creates a user the
  first time a subject signs in. Anyone your identity provider lets sign in to
  the application gets a user, so assign the application at the identity
  provider to the people who should have access.
- If it is not primary, the sign-in of an account without a user is refused.
  The account is created all the same. hadd has no API to list SAML accounts
  yet: its ID is the `account=acctsaml_...` of the `saml-response-accepted`
  audit event. Add it to a user, and the next sign-in works:

  ```shell-session
  $ hadd users add-accounts -id u_1234567890 -account acctsaml_1234567890
  ```

The API creates the same method:

```shell-session
$ curl -X POST "$HADD_ADDR/v1/auth-methods" \
    -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
    -d '{"type": "saml", "scope_id": "global", "name": "corp",
         "attributes": {"api_url_prefix": "https://hadd.example.com",
                        "idp_metadata": "<metadata XML>"}}'
```

To delete it, which also deletes its accounts:

```shell-session
$ hadd auth-methods delete -id amsaml_1234567890
```

To make it primary:

```shell-session
$ hadd scopes update -id global -primary-auth-method-id amsaml_1234567890
```

## Managed groups

To give roles to the groups your identity provider knows, name the assertion
attribute that holds them when you create the auth method. It cannot be changed
later.

```shell-session
$ hadd auth-methods create saml -scope-id global -name corp \
    -api-url-prefix https://hadd.example.com \
    -idp-metadata file://metadata.xml \
    -groups-attribute memberOf
```

Then create managed groups with a filter. The values of the attribute are at
`/groups`. The filter language is that of OIDC managed groups. Add the managed
group to a role as for any other principal.

```shell-session
$ hadd managed-groups create saml -auth-method-id amsaml_1234567890 \
    -name admins -filter '"admins" in "/groups"'
```

Membership is set when a user signs in, from the signed assertion, and stays
until that account's next sign-in. A new or changed filter, or a change at the
identity provider, takes effect then, not before. If the assertion does not
carry the attribute, the account is in no managed group, whatever the filters
say. A sign-in whose memberships cannot be updated is refused.

## In the web UI

In the admin UI, create the method under **Auth Methods**, **New**, **SAML**,
with the API URL prefix, the metadata XML and, for managed groups, the groups
attribute. The method's page shows the entity
ID and ACS URL to give your identity provider. Change the state with the state
menu, and make the method primary or delete it from the **Manage** menu. If the
method has a groups attribute, create its managed groups from the same menu and
edit them on the **Managed Groups** tab.

To sign in, choose the method on the login page of the admin UI or the desktop
client. A browser window opens for the identity provider, and the waiting screen
shows the code to type on the confirmation page.

## Sign in from the CLI

```shell-session
$ hadd authenticate saml -auth-method-id amsaml_1234567890
```

The command opens your browser and shows a code. Sign in at the identity
provider, then type the code on the hadd confirmation page. The code stops a
link that somebody else sends you from signing their client in as you, so type
only a code that your own client shows.

## Configuration reference

| Key | Type | Default | Notes | Example |
|---|---|---|---|---|
| `-api-url-prefix` | https URL | none | public address of the API | `https://hadd.example.com` |
| `-idp-metadata` | XML | none | one identity provider, a signing certificate and an `https` HTTP-Redirect sign-on address | `file://metadata.xml` |
| `-groups-attribute` | string | none | set at creation only | `memberOf` |
| state | `inactive`, `active-private`, `active-public` | `inactive` | changed with `change-state` | `active-private` |

## Security and audit

* Assertions must be signed by the certificate in the metadata.
* The code confirmed on the hadd page binds the sign-in to the client that
  asked for it.
* A sign-in writes a `saml-response-accepted` audit event that names the
  account.

## Limits

* A SAML auth method can not be updated. To change the identity provider's
  certificate or address, delete the method and create it again, which also
  deletes its accounts.
* SAML accounts can not be listed, read or created with the API. An account is
  made when its subject first signs in. The web UI shows a user's SAML accounts
  by ID only, can remove them and can not add one.
* No email or name is mapped. The login name of an account is the NameID the
  identity provider sends.
* Sign-in starts at hadd: a response that the identity provider sends on its own
  (IdP initiated login) is not accepted.
* [SCIM provisioning](scim.md) does not work with SAML auth methods.
* The web UI shows the members of a SAML managed group by ID only.
