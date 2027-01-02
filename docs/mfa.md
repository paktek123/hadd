# Multi-factor authentication

A user of a `password` auth method can add a second factor to their account: a
time-based one-time code (TOTP) from an authenticator app. After that the
password alone does not give an auth token. A target can also require that the
person connecting signed in with that second factor a short while ago.

## Business case

A password can be guessed, reused on another site or phished. hadd hands out
access to servers and databases, so a stolen password is a way into all the
targets its owner can reach. A second factor means the password is not enough.

* **Security and compliance teams** get a second factor on the accounts hadd
  itself manages, and can point to it when a control in a framework such as
  SOC 2, ISO 27001 or PCI DSS asks for multi-factor authentication for
  privileged access. hadd supports that control; it does not make you compliant.
* **Platform and SRE teams** without an identity provider, or with local
  break-glass accounts beside one, can protect those accounts without another
  product.
* **Engineering managers** can ask for a recent code before anyone connects to
  production, while staging stays as quick to reach as before.
* **Auditors** can see refused second factor codes and administrator resets in
  the observation events.

Without it, whoever learns a password, or finds an unattended terminal with an
old token, can authorize sessions until someone notices.

This applies to `password` accounts only. For `oidc`, `ldap` and `saml` auth
methods, turn on multi-factor authentication at the identity provider. No
setting requires users to enrol: each user chooses to.

## What an organisation uses it for

1. **A small team without an identity provider.** Each of five engineers enrols
   their own account, so a leaked password no longer opens the servers.
2. **Production needs a fresh sign-in.** A platform team sets a 15 minute
   maximum age on production targets. An engineer who signed in this morning
   must enter a code again before connecting.
3. **Break-glass accounts.** A large organisation signs people in through OIDC
   and keeps two `password` accounts for when the provider is down. Both enrol,
   and the recovery codes are kept in a safe.
4. **A lost phone.** An engineer uses a recovery code to remove the factor and
   enrols the new phone. If the recovery codes are gone too, an administrator
   resets the factor after checking who is asking.
5. **After a suspected password leak.** The security team looks for
   `mfa_verification_failed_account_id` in the observation events: each one is a
   correct password followed by a wrong code.
6. **Restricting who can reset.** An auditor reviews which roles name
   `reset-mfa`. A wildcard grant does not include it, so the list is explicit.

## Examples

The ids below are made up. Log in to the CLI first, as usual.

### Enrol

With the CLI:

```shell-session
$ hadd accounts enrol-mfa -id acctpw_1234567890
Please enter your password (it will be hidden):
Add this secret to your authenticator app. It is not shown again.

  Secret: <secret>
  URL:    otpauth://totp/hadd:alice?issuer=hadd&secret=<secret>

Please enter the code the app shows (it will be hidden):
The second factor is active. Store these recovery codes somewhere safe. Each works once and they are not shown again.

  <recovery code>
  ...
```

Ten recovery codes are shown. No QR code is shown: type the secret or paste the
URL into the app. The factor is active only after the code is accepted. Until
then you log in with the password alone, and running the command again starts
over with a new secret.

In the web UI, choose **Second factor** in the user menu. Enter your current
password and choose **Set up a second factor**. Add the secret or the setup URL
to your app, enter the code it shows, choose **Confirm** and store the recovery
codes.

With the API (`<token>` is your auth token):

```shell-session
$ curl -H "Authorization: Bearer <token>" -d '{"password":"<password>"}' \
    https://hadd.example.com:9200/v1/accounts/acctpw_1234567890:start-mfa-enrolment
{"secret":"<secret>","url":"otpauth://totp/hadd:alice?issuer=hadd&secret=<secret>"}

$ curl -H "Authorization: Bearer <token>" -d '{"password":"<password>","code":"<code>"}' \
    https://hadd.example.com:9200/v1/accounts/acctpw_1234567890:confirm-mfa-enrolment
{"recovery_codes":["<recovery code>", "..."]}
```

With the Go SDK (`api/accounts`):

```go
c := accounts.NewClient(client)
enrolment, err := c.StartMfaEnrolment(ctx, accountId, password)
// show enrolment.Secret or enrolment.Url once, then read a code
recoveryCodes, err := c.ConfirmMfaEnrolment(ctx, accountId, password, code)
```

Only the owner of an account can enrol it, whatever grants other users hold. It
needs the `change-password` action on the account, which the default roles give
users on their own account. Enrolling does not end tokens that were issued
before.

A code is accepted once: after enrolling, wait for the next one before you log
in.

### Log in

```shell-session
$ hadd authenticate password -auth-method-id ampw_1234567890 -login-name alice
Please enter the password (it will be hidden):
Please enter the code from your authenticator app, or a recovery code (it will be hidden):

Authentication information:
  ...
```

Six digits are read as a code from the app, anything else as a recovery code.
The second factor can only be typed: there is no flag or environment variable
for it, so a script without a terminal cannot log in to an enrolled account. The
web UI asks for it on its sign-in page, with **Use a recovery code** to switch.

With the API, `login` answers an enrolled account with a challenge and no token.
A second call with the command `mfa` returns the token:

```shell-session
$ curl -d '{"command":"login","attributes":{"login_name":"alice","password":"<password>"}}' \
    https://hadd.example.com:9200/v1/auth-methods/ampw_1234567890:authenticate
{"command":"login","attributes":{"mfa_required":true,"challenge":"<challenge>"}}

$ curl -d '{"command":"mfa","attributes":{"challenge":"<challenge>","code":"<code>"}}' \
    https://hadd.example.com:9200/v1/auth-methods/ampw_1234567890:authenticate
{"command":"mfa","attributes":{"token":"<token>", "...": "..."}}
```

Send `recovery_code` in place of `code` to use a recovery code. A challenge
works for 5 minutes and for one login; a wrong code does not use it up.

With the Go SDK (`api/authmethods`):

```go
c := authmethods.NewClient(client)
res, err := c.Authenticate(ctx, authMethodId, "login",
	map[string]any{"login_name": name, "password": password})
if err == nil && res.Attributes["mfa_required"] == true {
	res, err = c.Authenticate(ctx, authMethodId, "mfa",
		map[string]any{"challenge": res.Attributes["challenge"], "code": code})
}
```

### Remove your factor

```shell-session
$ hadd accounts remove-mfa -id acctpw_1234567890
Please enter your password (it will be hidden):
Please enter the code from your authenticator app, or a recovery code (it will be hidden):
The second factor was removed.
```

In the web UI, the **Second factor** page does the same. The page does not show
whether you have a factor, so it offers both set up and remove.

With the API, send exactly one of `code` and `recovery_code`:

```shell-session
$ curl -H "Authorization: Bearer <token>" \
    -d '{"password":"<password>","recovery_code":"<recovery code>"}' \
    https://hadd.example.com:9200/v1/accounts/acctpw_1234567890:remove-mfa
{}
```

```go
// one of code and recoveryCode, the other empty
err := accounts.NewClient(client).RemoveMfa(ctx, accountId, password, code, recoveryCode)
```

Removing deletes the factor with its recovery codes. Changing or setting the
password does not remove the factor. To change the factor or get new recovery
codes, remove it and enrol again.

### Reset another user's lost factor

Give an administrator role the grant. `actions=*` does not include `reset-mfa`:

```shell-session
$ hadd roles add-grants -id r_1234567890 \
    -grant "ids=*;type=account;actions=read,reset-mfa"
```

Then:

```shell-session
$ hadd accounts reset-mfa -id acctpw_1234567890
The second factor was removed. The account can log in with its password alone.
```

In the web UI, open the account under its auth method, choose **Manage**, then
**Reset second factor**. With the API, `POST
/v1/accounts/acctpw_1234567890:reset-mfa` with the body `{}`; with the Go SDK,
`ResetMfa(ctx, accountId)`.

No code or password of the user is needed, and a lock is removed with the
factor. The account then logs in with its password alone, so check who is asking
first, and have them enrol again. Tokens that were already issued are not ended,
but they no longer satisfy a target's second factor requirement.

### Require a recent second factor on a target

The requirement takes a number of seconds or a duration, from 1 second to 12
hours, on any target type, at create or with an update:

```shell-session
$ hadd targets update ssh -id tssh_1234567890 -mfa-max-age-seconds 15m
$ hadd targets create tcp -name prod-db -scope-id p_1234567890 \
    -default-port 5432 -address db.example.com -mfa-max-age-seconds 900
$ hadd targets read -id tssh_1234567890
  ...
    MFA Max Age Seconds:      900
$ hadd targets update ssh -id tssh_1234567890 -mfa-max-age-seconds null
```

The last command removes the requirement. With the API the field is
`mfa_max_age_seconds` (`null` in an update removes it). With the Go SDK
(`api/targets`) use `targets.WithMfaMaxAgeSeconds(900)` or
`targets.DefaultMfaMaxAgeSeconds()`. In the web UI it is **Second factor maximum
age** on the target form, in seconds; leave it empty to require none. Changing
it needs the `update` action on the target.

The requirement only protects accounts that have set up a second factor, and
enrolment is self-service, so get users enrolled before you rely on it.

### Walk-through: protect a production target

1. Alice enrols with `hadd accounts enrol-mfa` and stores the recovery codes.
   Result: "The second factor is active."
2. An administrator runs `hadd targets update ssh -id tssh_1234567890
   -mfa-max-age-seconds 15m`. Result: the target shows `MFA Max Age Seconds: 900`.
3. Alice, with a token from an hour ago, runs `hadd connect ssh -target-id
   tssh_1234567890`. Result: refused with "This target needs a recent second
   factor. Sign in again with your password and code."
4. Alice runs `hadd authenticate password` and enters her password and a code.
5. Alice runs `hadd connect ssh` again. Result: the session is authorized.

### Walk-through: a lost phone

1. Alice logs in and types a recovery code at the second prompt.
2. Alice runs `hadd accounts remove-mfa` with a second recovery code. Result:
   "The second factor was removed."
3. Alice runs `hadd accounts enrol-mfa` with the new phone.

With no recovery codes left, an administrator runs `hadd accounts reset-mfa`
(above) and Alice does step 3.

### Refusals

| When | Message |
| --- | --- |
| Wrong password, code or challenge at login, a used one, or a locked factor | `Unable to authenticate.` |
| Wrong password or code when enrolling or removing, or a locked factor | `The password or code was not accepted.` |
| Enrolling an account that has an active factor | `A second factor is already enrolled. Remove it first.` |
| An account id that is not a `password` account | `Must be the id of a password account.` |
| Removing with neither or both of `code` and `recovery_code` | `Exactly one of code and recovery_code is required.` |
| `enrol-mfa`, `remove-mfa` or `reset-mfa` without `-id` | `ID must be passed in via -id` |
| Enrolling or removing without a terminal | `Could not read the value: this command needs a terminal` |
| Logging in to an enrolled account without a terminal | `This account needs a second factor, which can only be typed in a terminal` |
| `-mfa-max-age-seconds 13h` | `Error parsing "13h": mfa-max-age-seconds must be between 1 second and 12h0m0s` |
| `mfa_max_age_seconds` over 43200 in the API | `This must be at most 43200 seconds.` |
| Authorizing a session without a recent enough second factor | `This target needs a recent second factor. Sign in again with your password and code.` |

## Configuration reference

There are no controller or worker configuration keys. The one setting is on a
target:

| Key | Type | Default | Limits | Example |
| --- | --- | --- | --- | --- |
| `mfa_max_age_seconds` | integer (the CLI also takes a duration) | not set, no requirement | 1 to 43200 | `900` |

These values are fixed:

| Value | Setting |
| --- | --- |
| Code | 6 digits, every 30 seconds (RFC 6238, SHA-1) |
| Clock difference allowed | one step before or after |
| Recovery codes | 10, each works once; case, spaces and dashes do not matter |
| Login challenge | 5 minutes, one login |
| Lockout | 5 wrong codes within 15 minutes lock the factor for 15 minutes |

## Security and audit

* After the password, no token is issued until a code or recovery code is
  accepted. Each code is accepted once.
* Wrong app codes and wrong recovery codes count together, per account, and a
  new login does not reset the count. While the factor is locked a right code is
  refused too.
* A refused login does not say whether the password, the code or a lock was the
  reason.
* `authorize-session` on a target with a requirement is allowed only when the
  auth token was issued by signing in with a second factor, that sign-in is no
  older than the target allows, and the factor used is still enrolled.
* The secret is stored encrypted with the database key of the scope. Recovery
  codes are stored as SHA-256 hashes.

Observation events are written for a wrong code at login
(`mfa_verification_failed_account_id`) and for an administrator reset that
removed a factor (`mfa_reset_account_id`, `mfa_reset_by_user_id`). No password,
secret, code, recovery code or challenge is written to an event.

## Limits

* TOTP codes and recovery codes can be phished: a phishing page that relays
  them in real time can use them.
* Only `password` accounts have a second factor. A user who signs in with OIDC,
  LDAP or SAML cannot connect to a target with a requirement, even if the
  identity provider asked for a second factor.
* The requirement is checked when the session is authorized. A session that
  already exists runs until it ends; set `-session-max-seconds` on the target to limit
  it.
* A code cannot be added to a token you already hold: sign in again.
