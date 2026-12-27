# RFC: RDP credential injection and session recording

Status: Approved for building by the owner on 2026-12-27 (#34).
Tracking: epic #34, issue #35.
Implemented by: #36, #37, #38, #39 (none started).

## Summary

Let an `rdp` target inject a password credential at the worker, and record the
session. Today `rdp` targets accept only the `brokered` purpose and the worker
relays their bytes like a `tcp` session.

## Non-goals

* Kerberos, smart card and Windows Hello sign-in.
* RemoteApp, RD Gateway and RD Connection Broker redirection.
* Live observation of a session (epic #70).

## Approach

Injection needs the worker to be an RDP endpoint on both sides: a server to the
user's client and a client to the target. It cannot be done by rewriting an
encrypted stream.

| Option | Notes |
| --- | --- |
| A. Terminate RDP in the worker, in Go | No native dependency. The protocol surface is large and parses hostile input. |
| B. Link a C library (cgo) | Mature protocol support, but adds native code and cgo to the worker build. |
| C. Run an external gateway beside the worker | Least code here, but the credential crosses a process boundary and recording depends on the gateway. |

Recommendation: A, limited to the features below, with every parser fuzzed.
No specific third-party module is chosen here. Before one is added, its
licence, maintenance and handling of malformed input must be reviewed in the
change that adds it.

## Connection flow

1. The client connects to the local listener opened by `boundary connect rdp`.
2. The worker answers the client with TLS and asks for no password: the session
   authorization has already authenticated the user. Whether each supported
   client accepts a server without Network Level Authentication, and which
   settings the CLI must pass, has to be confirmed by a prototype.
3. The worker connects to the target with TLS, verifies the certificate against
   the CA and server name stored on the target, and performs Network Level
   Authentication (CredSSP with NTLMv2) using the injected credential. There is
   no trust-on-first-use and no option to skip verification.
4. After the target accepts the credential, the worker relays the session.

The injected credential is `username_password` or
`username_password_domain`, delivered to the worker only, in the
per-connection protocol context.

## Redirection channels

Clipboard, drive, printer, port, smart card, audio input and USB redirection
move data around the recording. The worker removes them during capability
exchange. A later change may allow one at a time through an explicit target
setting, once it is recorded.

## Recording

* The worker writes the screen and input streams it has decrypted into a
  `internal/bsr` recording with a new protocol identifier, with the encryption
  and integrity checks the `ssh` recording uses.
* Decoding to images or video happens at export time (#39), never in the
  worker's data path.
* Keystrokes include passwords the user types inside the session. A recording
  is therefore secret material: it is stored encrypted and playback needs its
  own grant.
* A target that requires recording refuses the session when the recording
  cannot be started, and ends it when the recording can no longer be written.

## Controls that do not apply

Data masking and command guardrails work on text streams. They cannot be
enforced on a screen image, so a session on an `rdp` target that has such rules
must be refused rather than run without them.

## Delivery order

1. Protocol library in the worker with a fake server and client, fuzzed.
2. Controller: protocol context with the injected credential.
3. #36, which accepts the `injected_application` purpose, only together with or
   after the worker handler that enforces it.
4. #38, which accepts `enable_session_recording`, only after the worker records.

## Security decisions

Answered by the owner on 2026-12-27 (#34).

1. A client leg without Network Level Authentication is acceptable on a
   loopback-only listener, after a prototype confirms that real RDP clients
   accept it. No such confirmation has been made yet, so this is not to be
   relied on until it is.
2. NTLMv2 is acceptable on the worker-to-target leg. The limit must be
   documented: NTLMv2 is weaker than Kerberos, and targets or accounts that
   forbid NTLM cannot use injection.
3. Playing back a recording needs a separate grant that wildcard grants do not
   cover.
