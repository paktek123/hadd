# Step-up: targets that need a recent second factor

A target can require that the person connecting signed in with a second factor
a short while ago. The second factor is the TOTP code, or a recovery code, of a
password account. The design is in [rfc/mfa.md](rfc/mfa.md).

```shell-session
$ hadd targets update ssh -id tssh_1234567890 -mfa-max-age-seconds 15m
```

The value is a number of seconds or a duration, at most 12 hours. Every target
type takes it, at create or with an update. `null` removes the requirement. In
the API the field is `mfa_max_age_seconds`. Changing it needs the `update`
action on the target.

## What is checked

`authorize-session`, which `hadd connect` uses, is refused unless all of these
hold:

- the auth token was issued by signing in with a password and then a code;
- that sign-in is no older than the target allows;
- the factor used is still enrolled. Removing or replacing it ends this.

When a connection is refused, sign in again with your password and code, then
retry:

```shell-session
$ hadd authenticate password -auth-method-id ampw_1234567890 -login-name alice
```

A code cannot be added to a token you already hold.

## Limits

- Only password accounts have a second factor here. A user who signs in with
  OIDC, LDAP or SAML cannot connect to a target with this requirement, even if
  the identity provider asked for a second factor.
- The check is made when the session is authorized. A session that already
  exists runs until it ends, so set `session_max_seconds` to limit it.
- Auth tokens issued before an upgrade to this version carry no verification.
