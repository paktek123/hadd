# RDP credential injection

On an `rdp` target with an injected credential, the worker signs in to the
Windows server with Network Level Authentication (NTLMv2). The user never sees
the password. The design is in
[rfc/rdp-injection-recording.md](rfc/rdp-injection-recording.md).

## Set up

```bash
hadd targets create rdp -scope-id p_1234567890 -name win \
  -address win.internal.example.com \
  -upstream-ca-certificate file://rdp-ca.pem \
  -upstream-tls-server-name win.internal.example.com

hadd targets add-credential-sources -id trdp_1234567890 \
  -injected-application-credential-source credup_1234567890

hadd connect rdp -target-id trdp_1234567890
```

The credential is one user name and password, with or without a domain, stored
in hadd or read from a Vault generic credential library of type
`username_password` or `username_password_domain`. A target takes one injected
source. Brokered sources can be added next to it.

Set both TLS settings. A session with an injected credential and no CA
certificate or server name is refused. The API attributes are `ca_certificate`
and `tls_server_name`.

## Limits

- It has not been tried against a Windows server, or with `mstsc` or the macOS
  Windows App. FreeRDP 2 and 3 have been tested against the worker with an
  xrdp server, which has no Network Level Authentication.
- The connection from your RDP client to `hadd connect` asks for no password
  and uses no Network Level Authentication. Anyone who can reach that listener
  while the session is open gets the signed-in session. Keep the default
  loopback listener.
- Targets and accounts that forbid NTLM cannot use injection.
- Clipboard, drive, printer and other redirection is removed.
- There is no session recording.
