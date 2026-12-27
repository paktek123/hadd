# RFC: multi-factor authentication (TOTP)

Status: Approved for building by the owner on 2026-12-27 (see the decision on
#50). Where the security reviewer's safeguards on #50 differ from this
design, the safeguards win. Nothing may accept a setting that is not yet
enforced.  
Tracking: epic #50, issue #51

## Summary

A password account can enrol a TOTP factor. After that the password alone does
not give a token.

The code parameters (RFC 6238, HMAC-SHA1, 6 digits, 30 seconds, one step of
skew, 160 bit secret) follow the security decision recorded on #50.

## Storage

Per account: the secret, encrypted with the scope's KMS key; the last accepted
time step; the recovery codes as hashes; the failed attempt count and lock time.
These live in the database so that every controller sees them.

## Enrolment

1. The authenticated user re-authenticates with the password, asks to enrol and
   receives the secret and an `otpauth://` URI, once. An auth token alone is not
   enough, so a stolen token cannot add a factor.
2. The factor is active only after the user sends a valid code.
3. Activation returns the recovery codes, once. Each has at least 80 bits of
   entropy.

Removing or replacing a factor needs a current code or a recovery code. An
administrator with a specific grant can reset it for a user who lost both; that
is audited. A password change does not remove the factor.

## Authentication

`authenticate` with login name and password returns, for an enrolled account, a
challenge in place of a token. The challenge is short lived, bound to the auth
method and account, and can only be exchanged, together with a code, for a
token. It is single use, and random or MAC protected. A client that does not
know about challenges gets no token. No auth path, including the CLI and token
renewal of the login flow, gives an account with a factor a token without it.

- A code at or below the last accepted step is refused, checked and stored in
  one transaction.
- Five failures within 15 minutes lock the factor for 15 minutes. Failures are
  counted per account, for codes and recovery codes alike; a new challenge or
  password login does not reset the count. Password failures and code failures
  answer the same way.
- A recovery code works once; its removal is atomic.
- Codes are compared in constant time.

## Audit

Enrolment, a failed verification, a lock, removal and reset are each audited.
No secret, code or `otpauth://` URI appears in an error, log or event.

## Step-up (later)

A target option that requires a code entered within a set time before
`authorize-session`. It is rejected as "not yet supported" until the controller
checks it.

## Limits

TOTP does not stop a phishing page that relays codes in real time. That needs
WebAuthn, which is out of scope. SMS is excluded by #50.

## Order of work

1. TOTP, recovery code, challenge and lockout libraries (#50 and #52; under
   `internal/auth/mfa`, merged and not wired).
2. Migration and repository.
3. Authenticate flow (#53), then enrolment API and CLI, documentation.
