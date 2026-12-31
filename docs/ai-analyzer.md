# AI statement analyzer

The worker can ask a language model how risky a command is, and allow, record or
refuse it, or hold it until another user approves it, before it reaches the
target. It works on `exec` requests of `ssh`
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
- `low`, `medium` and `high` all have to be set, to `allow`, `warn`, `block`
  or `require_approval`. `warn` runs the command and records it; the user is
  not told. For `require_approval` see [Approvals](#approvals).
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
and recorded otherwise. `require_approval` counts as `block` here: a command
that could not be classified is not held for approval. A command that was
already approved runs with a warning (see [Approvals](#approvals)). The count
is kept by each worker.

When any level is `block` or `require_approval`, a `shell` request and a subsystem (such as `sftp`)
are refused, and only locale environment variables are passed on. This does not
stop input from reaching the target: see below.

Each command sent through the analyzer produces a `statement_analyzed` system
event on the worker, with the session, principal, target, rule, rule set hash,
level, action and reason. A refused `shell` request, subsystem or malformed
`exec` request produces one too, with the reason `not_inspectable`. Refused
environment variables do not. No event holds the command or any text from the
model.

## Approvals

A command rated at a `require_approval` level is refused, and a pending review
is recorded for the rule, target, user and exact command. Another user approves
it, and running the same command again succeeds, one time. Reviews are listed,
read and decided, and granted to users, as for
[guardrail command reviews](masking-and-guardrails.md#command-reviews). Their
rule id is `analyzer:` followed by the name of the analyzer rule.

- The command runs on the retry if the model rates it `allow`, `warn` or
  `require_approval` then.
- If it is rated `block` on the retry, it is refused, unless the approver chose
  **Run even though it's blocked**: `-run-even-if-blocked` on the command line,
  `run_even_if_blocked` in the API, `WithRunEvenIfBlocked` in the Go SDK. It is
  off unless chosen. Without it the approval is left unused until it lapses.
- If the model cannot rate the command on the retry, the approved command runs.
  The user gets a warning on the error output, and the `statement_analyzed`
  event has the action `warn` and the reason `approved_unrated`.

```bash
hadd guardrail-reviews approve -id <review id> -run-even-if-blocked
```

The option is only for reviews of analyzer rules; it is refused for any other,
and nothing is approved then.
- A review and its approval lapse after at most an hour.
- The person who ran the command is not told that a review is waiting, and
  approvers are not notified. A runbook run is never released by an approval.
- A command that a guardrail `require_review` rule also matches needs both
  approvals. Guardrails are checked first and use up their approval even when
  the analyzer then holds the command, so the guardrail one has to be given
  again.
- Upgrade controllers and workers before adding such a rule. A worker that does
  not support it refuses the session.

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
