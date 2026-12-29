# SSH credential injection

With credential injection the worker logs in to the SSH server with a
credential the user never sees. The worker terminates the SSH connection of the
client and opens its own to the target.

## Set it up

An `ssh` target needs a **host key policy** before it accepts an injected
credential: the pinned host keys of the server, or the host CAs that sign them,
in `authorized_keys` format (Ed25519, ECDSA or RSA keys; 16 entries at most).
There is no trust on first use.

The policy is set through the API in the target attributes
`host_key_policy_keys` and `host_key_policy_cas`, or with the Go client options
`targets.WithSshTargetHostKeyPolicyKeys` and
`targets.WithSshTargetHostKeyPolicyCas`. The `hadd targets` command has no
flags for them yet.

Then add one injected application credential source:

```bash
hadd targets add-credential-sources -id <target id> \
  -injected-application-credential-source <credential or library id>
```

These can be injected:

| Source | Credential |
|---|---|
| Static credential | username and password, or username and SSH private key |
| Vault SSH certificate library | signed certificate |
| Vault generic library | credential type `username_password` or `ssh_private_key` |

A target has one injected source at most. Brokered sources can be added next to
it. While a source is injected, the host key policy cannot be cleared.

## Connect

```bash
hadd connect ssh -target-id <target id>
```

The worker makes a new host key for each connection, and `hadd connect ssh`
verifies it. `putty` and `sshpass` are refused for such a session. A plain
`hadd connect` with a client you start yourself does not verify the worker.

## What is refused

* A connection through a worker that does not support injection, such as a
  worker from an earlier release.
* A server whose host key does not match the policy.
* Any session of an `ssh` target that has a host key policy but no injected
  credential: the worker terminates such a connection and has nothing to log in
  with. Clear the policy to use the target without injection.
* Session recording on `ssh` targets, which is not supported yet.

A change to a target's host key policy does not affect sessions that are
already authorized.
