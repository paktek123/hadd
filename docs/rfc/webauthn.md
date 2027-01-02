# RFC: WebAuthn security keys and passkeys

Status: Approved for building (security decision on #50, 2027-01-02). Where
[the decisions](#security-decisions) differ from the text below, the decisions
win. No key or setting is accepted by any API yet.  
Tracking: epic #50, issue #1446

## Summary

A `password` account can register security keys and passkeys (WebAuthn) as its
second factor, besides the TOTP factor described in [mfa.md](../mfa.md). A key
signs for one web origin, so a phishing page on another origin gets nothing it
can use. TOTP does not have that property.

Scope: `password` accounts only. For `oidc`, `ldap` and `saml` the identity
provider does this. Passwordless login is not part of this design: the password
is always asked first.

## Settings

A browser binds a key to a relying party id (a domain) and reports the origin of
the page that used it. A controller behind a proxy cannot learn either one
safely from a request, so an operator sets both on the password auth method:

| Attribute | Meaning | Example |
|---|---|---|
| `webauthn_rp_id` | Relying party id: the host name of the origin, or a parent domain of it | `hadd.example.com` |
| `webauthn_origins` | The exact origins (scheme, host, port) of the pages users open | `https://hadd.example.com` |

Rules:

- Both or neither. Unset means WebAuthn is off and every WebAuthn request is
  refused.
- An origin must be `https`, except `http://localhost` for development. Its host
  must equal the relying party id or be a subdomain of it. No wildcards.
- `Host`, `Origin` and `X-Forwarded-*` request headers are never used to derive
  either value. The origin a client reports is only compared with the list. A
  proxy must serve the web UI and API on a listed origin; TLS may end at it.
- Changing `webauthn_rp_id` makes every registered key unusable. The change is
  refused while keys exist.
- Setting them needs `update` on the auth method. Both the CLI and the web UI
  edit them.

## Registering a key

Only the owner of the account can register a key, as for TOTP enrolment.

1. The user enters the password again and, when the account already has a
   factor, a current second factor (key, TOTP code or recovery code). A stolen
   auth token, or token plus password, must not be enough to add a key to an
   account that has a factor.
2. The controller returns creation options with a new random challenge, the
   account's existing credential ids (so a key is not registered twice),
   `userVerification: required` and `attestation: none`.
3. The browser calls `navigator.credentials.create`. The controller checks the
   challenge, type, origin, relying party id hash, user presence and user
   verification, then stores the public key with a name the user gives.
4. If this is the account's first factor, 10 recovery codes are returned once.

An account can hold up to 10 keys. The web UI and `hadd accounts` list them by
name, creation time and last use, and rename or remove them.

## Signing in

`authenticate` with `login` answers an enrolled account with `mfa_required`, the
`challenge` it returns today, and the factor types the account has. For a key,
the client asks for assertion options for that login challenge and sends the
assertion with the `mfa` command, in place of `code` or `recovery_code`.

The controller verifies, in one transaction: the login challenge (unused, same
account and auth method), the assertion challenge, type, origin, relying party
id hash, user presence, user verification, that the credential belongs to this
account, and the signature. The signature counter rule: when either the stored
or the new counter is not zero, the new one must be greater; otherwise the login
is refused and an event is written. Counter and challenge are updated with
compare-and-set. Failed assertions count towards the same per-account lockout as
wrong codes.

### Web UI

The sign-in page offers **Use a security key**. The browser API does the rest.

### CLI

The CLI has no browser and hadd takes no dependency on a USB or platform
authenticator library (it would need cgo and per-platform code). The CLI hands
off to a browser on the same machine:

1. After the password, the CLI listens on `127.0.0.1` on a random port and
   creates a random verifier. It sends the SHA-256 of the verifier and the port
   to the controller with the login challenge.
2. It opens (and prints) a page on a configured origin. The page shows what is
   being signed in to and asks for the key.
3. After a good assertion the controller redirects the browser to the loopback
   port with a single-use code.
4. The CLI exchanges the login challenge, the code and the verifier for the auth
   token. The browser never receives the token.

The token is released only to a client that holds both the verifier and the
code. A person who is sent the link on another machine cannot complete another
person's login, because the code goes to their own loopback address. On a
machine with no browser (a headless server, most SSH sessions) the CLI offers
TOTP or a recovery code; an account with only keys cannot log in there.

`hadd accounts add-security-key` uses the same hand-off to register. Every other
key operation (list, rename, remove) is a plain API call.

## Per-target requirement

`mfa_max_age_seconds` on a target does not change. A login finished with a key
writes `auth_token_second_factor` like a code does. The check in
`target.(Repository).CheckStepUp` today joins the TOTP table; it must count a
verification only while the factor it was made with still exists, whatever its
type. So the row gains the id of the factor used, and removing that key ends the
step-up standing of tokens made with it.

A "require a security key" setting per target is not part of this design.

## Recovery

- A lost key: sign in with another key, the TOTP factor or a recovery code, then
  remove the lost key.
- Removing a key needs the password and a current factor. Removing the last
  factor turns the second factor off and deletes the recovery codes.
- Everything lost: an administrator runs `reset-mfa` (web UI: **Reset second
  factor**), which already needs a grant that names it. It removes all keys,
  TOTP and recovery codes, and is audited.
- `webauthn_rp_id` unset or the domain lost: logins with a key are refused.
  Accounts fall back to TOTP or recovery codes; an account is never let in with
  the password alone because WebAuthn is off.

## Storage and migration

Today `auth_password_mfa_recovery_code` and `auth_password_mfa_used_challenge`
reference `auth_password_mfa_totp`, which also holds the lockout counters. An
account with keys and no TOTP needs them, so a new migration (next free number):

- adds `auth_password_mfa_account` (account id, failure count, window start,
  lock time), backfills it from `auth_password_mfa_totp` and moves the two
  foreign keys to it. The counters keep their values;
- adds `auth_password_mfa_webauthn_credential`: public id, account id,
  credential id (unique per auth method), public key (COSE bytes, not secret),
  signature counter, transports, name, create and last use times. Identity
  columns are immutable and the counter cannot decrease;
- adds `auth_password_mfa_webauthn_challenge`: hash, account, purpose
  (register or assert), expiry, used once;
- adds the two settings to the password auth method and the factor id to
  `auth_token_second_factor`.

Challenges live in the database so any controller can finish what another
started. A database backup holds public keys and hashes only for this feature.

## Audit

Registration, failed assertion, counter regression, lock, rename, removal and
reset each write an event with account, auth method and credential public ids.
No challenge, assertion, code, verifier or token appears in an error, log or
event.

## Slices

1. Auth method settings with validation, rejected as "not yet supported" until
   slice 3.
2. Verification library and storage.
3. Registration and sign-in through the API and web UI, turning the settings on.
4. CLI hand-off.
5. `docs/mfa.md`, CHANGELOG and README.

Enforcement first: a key cannot be registered until sign-in verifies it, so no
account can believe it is protected when it is not.

## Security decisions

The security reviewer answered the ten questions on #50. In short:

1. **Origin and relying party** live on the auth method; setting them needs
   `update` on it and writes an audit event with the old and new values.
   `webauthn_rp_id` is a lowercase DNS name (no IP, port or scheme). Every
   origin is `https`, or `http://localhost`, with a host equal to or under the
   id; no wildcards; at most 10.
2. **Challenges** are 32 random bytes, last 5 minutes, are used once
   (compare-and-set), are stored as a SHA-256 hash and are bound to account,
   auth method and purpose. An assertion challenge is also bound to the login
   challenge.
3. **Attestation** `none`, no authenticator allow list now.
4. **User verification** is required, and checked by hadd itself.
5. **Synced passkeys** are accepted with the counter rule above. The
   documentation says that they bind less to a device.
6. **Fail closed.** An account with any factor always counts as enrolled. With
   WebAuthn off it may use TOTP or a recovery code; with only keys it is
   refused until WebAuthn is on again or an administrator runs `reset-mfa`. A
   password alone is never enough.
7. **CLI hand-off** as described, plus a short comparison code shown in the
   page and the terminal. The code from the browser is single use, lasts 60
   seconds, is stored as a hash and is bound to the login challenge and the
   loopback port (127.0.0.1, port 1024 or above). The verifier is compared in
   constant time, the browser never receives the token, and failures count
   toward the lockout.
8. **Downgrade.** No "turn TOTP off" and no "require a key" for now. Accounts
   with only keys still get recovery codes; their use is audited and counts
   toward the lockout. Adding, removing or renaming a key needs the password and
   a current factor. To be asked again after slice 3.
9. **Dependency** `github.com/go-webauthn/webauthn`, pinned, imported by one
   package, reviewed with `govulncheck`.
10. **Changing the domain** is refused while keys exist; users remove their
    keys, or an administrator runs `reset-mfa`.

Required: the settings of slice 1 are rejected as "not yet supported" until
slice 3 verifies keys at sign-in; no challenge, assertion, code, verifier,
token or key material appears in an error, log or event; the lockout is shared
with TOTP; challenge and counter use compare-and-set in one transaction; the
step-up check counts a verification only while its factor exists; every change
writes an audit event with public ids only.
