# RFC: SAML authentication

Status: Approved for building by the owner on 2026-12-27 (see the decision on
#45). Where the security reviewer's safeguards on #45 differ from this
design, the safeguards win. Nothing may accept a setting that is not yet
enforced.
The library is `github.com/russellhaering/gosaml2` with `goxmldsig` (#46).  
Tracking: epic #45, issue #46

## Summary

A `saml` auth method, modelled on `internal/auth/oidc`: the controller is the
service provider, the identity provider asserts who the user is.

## Flow

SP initiated only. The controller sends an unsigned `AuthnRequest` with the
redirect binding and receives the response on an ACS endpoint with the POST
binding. It keeps the request id and the login attempt, so that the token goes
to the client that started it, as with OIDC. IdP initiated responses are
refused.

The browser ends on a confirmation page that names the client. The token is
created only when the user confirms there and types the code their client
shows. The page does not show the code: somebody else who learns the client's
login link must not be able to sign that client in as themselves.

The auth method publishes SP metadata (entity id and ACS URL) for the identity
provider. Both URLs come from the configured public address, never from the
request's `Host` header.

## Signature verification

This is the part that decides whether SAML is safe, and it must not be written
by hand.

- Use a maintained library for XML canonicalisation and signature verification.
  Recommendation: `github.com/russellhaering/goxmldsig` through
  `github.com/russellhaering/gosaml2`, or `github.com/crewjam/saml`. The choice
  needs a review of each library's security advisories at the time of adoption,
  with a pinned version.
- Require a signature on the assertion, made with a certificate from the
  configured IdP metadata. A certificate inside the response is never trusted.
- Allow RSA and ECDSA with SHA-256 or stronger. Refuse SHA-1.
- Read user data only from the element whose signature was verified. This is the
  defence against signature wrapping (XSW): refuse a response with more than one
  assertion, duplicate ids or a DTD.
- Encrypted assertions are not supported at first and are refused.

## Other checks

| Check | Rule |
| --- | --- |
| Status | success |
| Issuer | the entity id from the configured IdP metadata, on the assertion and, if present, on the response |
| Subject confirmation | `bearer`, with `Recipient`, `NotOnOrAfter` and `InResponseTo` checked |
| Audience | the SP entity id |
| Destination and recipient | the ACS URL |
| `InResponseTo` | an outstanding request of this auth method, used once |
| Time window | `NotBefore` and `NotOnOrAfter` with at most 3 minutes of skew |
| Replay | the assertion id is stored until it expires, in the database so that all controllers see it |
| Size | bounded before parsing |

Any failed or missing check refuses the login. The message to the user does not
say which; the audit event does.

## Attributes

The subject is the persistent `NameID`; a transient one is refused. Email, name
and groups come from configurable attribute names. Groups feed managed groups
with the same filter mechanism as OIDC. A single valued attribute with several
values is refused.

## Order of work

1. Parsers and checks without trust (#45; under `internal/auth/saml`, merged
   and not wired).
2. Signature verification with the chosen library, with XSW test cases.
3. #47 storage, including the shared replay table.
4. #48 login flow, then #49 API, CLI and documentation.
