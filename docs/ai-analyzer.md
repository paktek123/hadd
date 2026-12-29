# AI statement analyzer

The worker can ask a language model how risky a command is, and allow, record or
refuse it before it reaches the target. It works on `exec` requests of `ssh`
sessions that use an [injected credential](ssh-credential-injection.md).

**The command text leaves your network.** The worker redacts it first, and
sends it to the model you configure. Redaction is best effort: an unquoted
secret of no known shape is not found.

## Configuration

The rules go in the controller configuration:

```hcl
analyzer_rules "prod" {
  target_ids = ["tssh_1234567890"]   # or all_targets = true
  triggers   = ["rm", "drop"]        # or all_statements = true
  low        = "allow"
  medium     = "warn"
  high       = "block"
}
```

The model goes in the configuration of each worker that serves those targets:

```hcl
analyzer_model {
  api_key = "env://ANTHROPIC_API_KEY"   # or file:///path/to/key
  # model    = "claude-opus-5-6"
  # base_url = "https://api.anthropic.com"
}
```

- A target named by a rule requires the analyzer. It gets no session through a
  worker without `analyzer_model`, and no other kind of session: see
  [which sessions rules work on](masking-and-guardrails.md#which-sessions-the-rules-work-on).
  `all_targets = true` therefore stops every session that is not an `ssh`
  session with an injected credential.
- A rule names its targets and either its trigger words or
  `all_statements = true`. A trigger word matches wherever it appears as a
  word, ignoring case. A command without one is not sent to the model and is
  allowed.
- `low`, `medium` and `high` all have to be set, to `allow`, `warn` or `block`.
  `warn` runs the command and records it; the user is not told.
  `require_approval` is not supported.
- A target matches one rule.
- `base_url` has to be an `https` address. Private and other special-purpose
  addresses are refused.
- A rule block that does not load stops the controller from starting.
- The controller reads the rules again on `SIGHUP`. **A reload that is refused
  changes nothing**: the previous rules stay, and a target that only the new
  blocks name keeps getting sessions with no analyzer. This also happens when
  the refused block is a masking or guardrail one. After a `SIGHUP`, check the
  controller log for an error. Removing every rule block is refused too:
  restart the controller to turn the last rules off.
- A worker reads `analyzer_model` when it starts.

## What happens to a command

A command cannot be classified when the model fails or takes more than 30
seconds, when the command is too long or cannot be redacted safely (for example
quotes together with `--` or `#`), or when the session has used its 100 model
calls. Such a command is refused if any level of the rule is `block`, and run
and recorded otherwise. The count is kept by each worker.

When any level is `block`, a `shell` request and a subsystem (such as `sftp`)
are refused, and only locale environment variables are passed on. This does not
stop input from reaching the target: see below.

Each command sent through the analyzer produces a `statement_analyzed` system
event on the worker, with the session, principal, target, rule, rule set hash,
level, action and reason. A refused `shell` request, subsystem or malformed
`exec` request produces one too, with the reason `not_inspectable`. Refused
environment variables do not. No event holds the command or any text from the
model.

## What it does not do

**Only the command line of an `exec` request is inspected. Input that is piped
or typed into an allowed command is not.** `ssh -t host bash` is an interactive
shell, and `echo "drop table x" | ssh host psql` runs a statement the analyzer
never sees. This holds under a `block` rule too. With trigger words, `bash` or
`psql` matches none of them, so the model is not asked at all.

Trigger words are easy to avoid, for example with `r""m`, a script, or
`base64 -d | sh`.

The model judges one command line. It does not see what a script on the target
contains, and it can be wrong. Do not use it as the only control:
[guardrails](masking-and-guardrails.md) refuse commands by fixed rules, and run
first.
