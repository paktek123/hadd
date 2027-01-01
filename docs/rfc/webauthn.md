# RFC: WebAuthn security keys and passkeys

Status: Proposed. Nothing described here exists yet. No code until the security
questions at the end are answered, and nothing may accept a setting that is not
yet enforced.  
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

## Security questions for the owner and the security reviewer

1. **Origin and relying party.** Is an exact origin list on the auth method
   right, or should it be controller configuration, so that an auth method
   administrator cannot point it at another origin? Recommendation: auth method,
   with the change audited.
2. **Challenge lifetime and replay.** Recommendation: 32 random bytes, 5
   minutes, single use, stored as a hash, bound to account and purpose.
3. **Attestation.** Recommendation: `none`, and no authenticator allow list.
   Should an organisation be able to require particular hardware later?
4. **User verification.** Recommendation: required (PIN or biometric), which
   refuses keys that can do neither. Is that too strict?
5. **Synced passkeys.** They leave the device and often report a zero counter.
   Recommendation: accept them and say so in the documentation.
6. **Fail closed.** Is the fallback to TOTP and recovery codes acceptable when
   WebAuthn is turned off, or should such accounts be refused until reset?
7. **CLI hand-off.** Is the verifier plus loopback code enough against a
   phished login link and against another local user? Should the page also show
   a short code to compare with the terminal?
8. **Downgrade.** An account with both a key and TOTP can still be phished
   through TOTP. Registering a first key also returns 10 recovery codes, which
   can be phished and used instead of the key. Should a user be able to turn
   TOTP off for their account, or a target be able to require a key? Should an
   account with only keys get recovery codes at all?
9. **Dependency.** Recommendation: `github.com/go-webauthn/webauthn`
   (BSD-3-Clause), pinned, instead of writing CBOR and COSE parsing. Is a new
   dependency in the authentication path agreed?
10. **Changing the domain.** `webauthn_rp_id` cannot change while keys exist, so
    moving to a new domain means removing every key first. Is that acceptable,
    or is a migration procedure needed?
