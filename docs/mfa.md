# Multi-factor authentication

A user of a `password` auth method can add a second factor to their account: a
time-based one-time code (TOTP) from an authenticator app. After that the
password alone does not give an auth token.

This applies to `password` accounts only. For `oidc`, `ldap` and `saml` auth
methods, turn on multi-factor authentication at the identity provider. No
setting requires users to enrol: each user chooses to. The design is in
[rfc/mfa.md](rfc/mfa.md).

## Enrol

Log in with the password account, then use the web UI or the CLI.

In the web UI, choose **Second factor** in the user menu. Enter your current
password and choose **Set up a second factor**. Add the secret or the setup URL
to your authenticator app, enter the code the app shows, and store the recovery
codes. No QR code is shown.

With the CLI, run:

```bash
hadd accounts enrol-mfa -id <account id>
```

The output of `hadd authenticate password` shows your account id. The command
needs a terminal, and:

1. asks for your password again;
2. shows a secret and an `otpauth://` URL, once. Add either to your
   authenticator app. No QR code is shown;
3. asks for the code the app shows;
4. shows 10 recovery codes, once. Store them somewhere safe.

The factor is active only after step 3. Until then you log in with the password
alone, and running the command again starts over with a new secret. To replace
an active factor, remove it first.

Only the owner of an account can enrol it, whatever grants other users hold. It
needs the `change-password` action on the account, which hadd's default roles
give users on their own account. Enrolling does not end tokens that were issued
before.

Codes have 6 digits and change every 30 seconds (RFC 6238, SHA-1). The code of
the step before or after is accepted too, so the clocks of the controllers and
the phone have to be roughly right. A code is accepted once: after enrolling,
wait for the next one before you log in.

## Log in

```bash
hadd authenticate password -auth-method-id <auth method id> -login-name <name>
```

After the password, the command asks for a code from the app, or a recovery
code. The code can only be typed: there is no flag or environment variable for
it, so a script without a terminal can not log in to an enrolled account. The
web UI asks for the code on its sign-in page.

With the API, `authenticate` with the command `login` answers an enrolled account
with the attributes `mfa_required` and `challenge`, and no token. Call
`authenticate` again with the command `mfa` and the attributes `challenge` and
exactly one of `code` and `recovery_code`. A challenge works for 5 minutes and
for one login; a wrong code does not use it up.

## Recovery codes

A recovery code replaces a code from the app, to log in or to remove the factor.
Each works once. Case, spaces and dashes do not matter. There is no command to
get a new set: remove the factor and enrol again.

## Lockout

After 5 wrong codes within 15 minutes the second factor is locked for 15
minutes. Wrong app codes and wrong recovery codes count together, per account,
and a new login does not reset the count. While it is locked, a right code is
refused too. A refused login does not say whether the password, the code or a
lock was the reason.

## Remove

```bash
hadd accounts remove-mfa -id <account id>
```

In the web UI, the **Second factor** page does the same. The page does not show
whether you have a factor, so it offers both set up and remove.

Removing asks for your password and a code or a recovery code, and deletes the
factor with its recovery codes. Changing or setting the password does not remove
the factor.

## Reset a lost factor

A user who has lost both the app and the recovery codes needs an administrator:

```bash
hadd accounts reset-mfa -id <account id>
```

In the web UI, open the account under its auth method and choose **Manage**,
then **Reset second factor**.

No code or password of the user is needed, and a lock is removed with the
factor. The account then logs in with its password alone, so check who is asking
first, and have them enrol again. Tokens that were already issued are not ended.

The caller needs a grant that names `reset-mfa`. `actions=*` does not include it.
For all accounts that the role applies to:

```bash
hadd roles add-grants -id <role id> \
  -grant "ids=*;type=account;actions=read,reset-mfa"
```

## Require a recent second factor on a target

A target can require that the person connecting signed in with a second factor
a short while ago.

The requirement only protects accounts that have already set up MFA, because
enrolment is self-service, so get users enrolled before relying on it.

```shell-session
$ hadd targets update ssh -id tssh_1234567890 -mfa-max-age-seconds 15m
```

The value is a number of seconds or a duration, at most 12 hours. Every target
type takes it, at create or with an update. `null` removes the requirement. In
the API the field is `mfa_max_age_seconds`. Changing it needs the `update`
action on the target.

In the web UI the setting is **Second factor maximum age** on the target form,
in seconds. Leave it empty to require none.

### What is checked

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

### Limits

- Only password accounts have a second factor here. A user who signs in with
  OIDC, LDAP or SAML cannot connect to a target with this requirement, even if
  the identity provider asked for a second factor.
- The check is made when the session is authorized. A session that already
  exists runs until it ends, so set `session_max_seconds` to limit it.
- Auth tokens issued before an upgrade to this version carry no verification.

## What is stored and recorded

The secret is stored encrypted with the database key of the scope. Recovery
codes are stored as SHA-256 hashes. A wrong code at login and a reset by an
administrator are written as observation events, the reset with who did it. No
secret or code is written to an event.
