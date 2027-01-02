# SSH credential injection

With credential injection the worker logs in to the SSH server with a
credential the user never sees. The worker ends the SSH connection of the
client and opens its own to the target, after checking the target's host key
against the keys you pinned.

## Business case

A shared SSH password or private key that reaches a laptop can be copied, kept
and reused after its owner has changed role or left. Rotating it means finding
everyone who holds it. With injection the credential stays in hadd or Vault and
only the worker uses it, so access is granted and removed with hadd roles.

* **Security teams** stop distributing server keys and passwords.
* **Platform and SRE teams** rotate a credential in one place, or use
  short-lived Vault certificates and stop managing `authorized_keys` per person.
* **Auditors** can see who was allowed to open a session on a server. This
  supports access-control requirements such as least privilege and removal of
  access; it does not by itself make you compliant with any standard.
* **Developers** connect with one command and have no key to look after.

Without it every person who needs the server needs the secret.

## What an organisation uses it for

1. **Contractor access.** A small company lets a contractor fix a server for a
   week. An administrator adds the contractor to a role with
   `authorize-session` on that target and removes them afterwards. No key is
   handed over and none has to be rotated.
2. **A shared service account.** A platform team's `deploy` account has one key.
   They store it in hadd and inject it. Engineers log in as `deploy` without
   holding the key.
3. **Short-lived certificates.** A larger company's servers trust the Vault SSH
   CA. A `vault-ssh-certificate` library gives each session its own signed
   certificate, so there is no long-lived key on the servers or laptops.
4. **Rotation after an incident.** A laptop is lost. Because no server secret
   was on it, the team disables the person's hadd account instead of replacing
   keys across the fleet.
5. **Appliances with passwords only.** A network appliance supports a single
   password. The worker types it, and operators never learn it.
6. **Audit preparation.** An auditor asks who could reach production servers.
   The team answers from hadd role grants, since the server credential is not
   held by people.

## Examples

The examples use placeholder ids such as `tssh_1234567890`.

### Grants

An administrator who sets up a target needs `create`, `update`, `read` and
`add-credential-sources` on it; a user needs `authorize-session`:

```sh
hadd roles add-grants -id r_1234567890 \
  -grant 'ids=tssh_1234567890;actions=read,authorize-session'
```

### Pin the host key

An `ssh` target needs a **host key policy** before it accepts an injected
credential: pinned host keys of the server, or host CAs that sign them, in
`authorized_keys` format. Ed25519, ECDSA and RSA keys of at least 3072 bits are
accepted, 16 entries at most. Entries with options or wildcards are refused.
There is no trust on first use. Read the key from a source you trust, such as
the server's console:

```sh
cat /etc/ssh/ssh_host_ed25519_key.pub > server.pub
```

Create the target with it, or add it later:

```sh
hadd targets create ssh -scope-id p_1234567890 -name web-1 \
  -address web-1.example.com -host-key-policy-key file://server.pub

hadd targets update ssh -id tssh_1234567890 \
  -host-key-policy-key file://server.pub
```

Each flag takes a key, or a `file://` or `env://` reference with one key per
line, can be repeated, and replaces the whole list. Pin several keys when a
server offers more than one or is being rekeyed:

```sh
hadd targets update ssh -id tssh_1234567890 \
  -host-key-policy-key file://ed25519.pub \
  -host-key-policy-key file://rsa.pub
```

Trust every host certificate a CA signs instead:

```sh
hadd targets update ssh -id tssh_1234567890 \
  -host-key-policy-ca file://host_ca.pub
```

Clear a list with `null`. Read the policy back with
`hadd targets read -id tssh_1234567890`. In the API the fields are the target
attributes `host_key_policy_keys` and `host_key_policy_cas`:

```sh
curl -X PATCH "$HADD_ADDR/v1/targets/tssh_1234567890" \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"version": 2, "attributes": {"host_key_policy_keys": ["ssh-ed25519 <base64 key>"]}}'
```

With the Go SDK:

```go
client := targets.NewClient(apiClient)
_, err := client.Update(ctx, "tssh_1234567890", version,
	targets.WithSshTargetHostKeyPolicyKeys([]string{"ssh-ed25519 <base64 key>"}))
```

### Store the credential

A username and password, or a username and private key, in a static store:

```sh
hadd credential-stores create static -scope-id p_1234567890

hadd credentials create username-password -credential-store-id csst_1234567890 \
  -username deploy -password env://SSH_PASSWORD

hadd credentials create ssh-private-key -credential-store-id csst_1234567890 \
  -username deploy -private-key file://id_ed25519 \
  -private-key-passphrase env://SSH_KEY_PASSPHRASE
```

From Vault, a signed certificate per session:

```sh
hadd credential-libraries create vault-ssh-certificate \
  -credential-store-id csvlt_1234567890 \
  -vault-path ssh/sign/deploy -username deploy
```

or a secret read through a generic library with credential type
`username_password` or `ssh_private_key`:

```sh
hadd credential-libraries create vault-generic \
  -credential-store-id csvlt_1234567890 \
  -vault-path secret/data/ssh/deploy -credential-type ssh_private_key
```

### Inject it

```sh
hadd targets add-credential-sources -id tssh_1234567890 \
  -injected-application-credential-source credup_1234567890
```

A target has at most one injected source. Brokered sources can be added next to
it. Swap or remove the injected source with `set-credential-sources` and
`remove-credential-sources`, which take the same flag:

```sh
hadd targets remove-credential-sources -id tssh_1234567890 \
  -injected-application-credential-source credup_1234567890
```

### Connect

```sh
hadd connect ssh -target-id tssh_1234567890
hadd connect ssh -target-id tssh_1234567890 -remote-command uptime
```

The worker makes a new host key for each connection, and `hadd connect ssh`
verifies it. A plain `hadd connect` with a client you start yourself does not
verify the worker.

### What a session can do

The client can open session channels, up to 10 at a time, and ask for a
terminal, a shell, a command or a subsystem (for example `sftp`). Port
forwarding, agent forwarding and X11 forwarding are refused. Recording,
guardrails, masking and moderation restrict sessions further; see their pages.

### Walk-through: a shared deploy account

1. Pin the server's key: `hadd targets update ssh -id tssh_1234567890 -host-key-policy-key file://server.pub`.
   The command prints the target with the policy.
2. Store the key with `hadd credentials create ssh-private-key`. The output
   shows an HMAC of the key, never the key.
3. Inject it with `hadd targets add-credential-sources`. The output lists the
   source under the injected application credential sources.
4. Grant the team `authorize-session` on the target.
5. A developer runs `hadd connect ssh -target-id tssh_1234567890` and gets a
   shell as `deploy`.

### Refusals

| What was tried | Refusal |
|---|---|
| Injecting on a target with no host key policy | `The target needs a host key policy first.` |
| A second injected source | `SSH targets support one injected application credential source.` |
| Clearing the policy while a source is injected | `A host key policy is required while a credential is injected.` |
| A key that is not accepted in an update | `Invalid host key policy.` |
| Removing the source of a recorded target | `Disable session recording before removing the injected credential source.` |
| `hadd connect ssh -style putty` on such a session | `This session needs the worker's host key verified, which only the "ssh" style supports` |

A connection is also refused when:

* the worker does not support injection, such as a worker from an earlier
  release;
* the server's host key does not match the policy;
* the target has a host key policy but no injected credential: the worker ends
  such a connection and has nothing to log in with. Clear the policy to use the
  target without injection.

A change to a target's host key policy does not affect sessions that are already
authorized. With injection set up, sessions can also be
[recorded](ssh-session-recording.md).

## Configuration reference

| Key | Type | Default | Limits | Example |
|---|---|---|---|---|
| `attributes.host_key_policy_keys` | list of strings | empty | 16 entries, Ed25519, ECDSA or RSA of 3072 bits or more, 4 KiB each | `["ssh-ed25519 <base64 key>"]` |
| `attributes.host_key_policy_cas` | list of strings | empty | as above | `["ssh-ed25519 <base64 CA key>"]` |
| injected application credential source | id | none | one | `credup_1234567890` |

There is no controller or worker configuration key for injection.

## Security and audit

* The credential is sent to the worker encrypted to that worker, and is not
  given to the client.
* The host key of the server is checked before the worker authenticates.
* A change to a host key policy writes an audit event,
  `ssh_target_host_key_policy_change`, with `user_id`, the target id and the
  fingerprints before and after.
* A server key that does not match writes an observation event,
  `ssh_upstream_host_key_verification_failed`, with `target_id` and
  `host_key_fingerprint`. Other refusals write `ssh_session_rejected` with
  `target_id` and `reason`.
* Passwords, private keys and passphrases are never written to these events.

## Limits

* One injected source per target.
* No trust on first use, and no fallback when the key does not match.
* `putty` and `sshpass` are refused for these sessions.
