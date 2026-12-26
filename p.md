Syslog messages now carry the event type as MSGID and a matching severity. Closes #807. Refs #54.

Built on a8541f797.

**Enforcement:** nothing newly accepted by configuration.

**Verified:** `go test ./internal/event/...` passed locally.

**Not reviewed:** no security or code review has been done on this PR.


🤖 Generated with [Claude Code](https://claude.com/claude-code)
