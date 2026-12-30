# SAML login

hadd can sign users in with a SAML 2.0 identity provider. You manage SAML auth
methods with the web UI, the API or the CLI. The design is in
[rfc/saml.md](rfc/saml.md).

## What is not built yet

- Accounts cannot be listed, read or created with the API. An account is made
  when its subject first signs in. The web UI shows a user's SAML accounts by ID
  only, can remove them, and cannot add one.
- No email or name is mapped, so accounts have neither. The login name
  of an account is the NameID the identity provider sends.
- A SAML auth method cannot be updated. To change the identity provider's
  certificate or address, delete the method and create it again, which also
  deletes its accounts.
- SCIM and IdP initiated login are not supported.
- The web UI shows the members of a SAML managed group by ID only, because
  SAML accounts cannot be read.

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
