// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/runbooks"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

// RunCommand is "hadd runbooks run" and the list-runs, read-run, approve-run
// and deny-run subcommands, named by Func.
type RunCommand struct {
	*base.Command
	Func string

	flagId        string
	flagScopeId   string
	flagSessionId string
	flagParams    paramValues
	flagTtl       time.Duration
}

var runSynopses = map[string]string{
	"run":         "Ask for a run of a runbook over one of your ssh sessions",
	"list-runs":   "List the runbook runs of a project",
	"read-run":    "Read a runbook run before deciding it",
	"approve-run": "Approve a runbook run",
	"deny-run":    "Refuse a runbook run",
}

// connectHint is the command that starts an approved run.
const connectHint = "hadd connect ssh -authz-token <authorization-token> -remote-command hadd-runbook-run"

// paramValues collects -param name=value flags. A name given twice is refused
// rather than one value silently replacing the other.
type paramValues struct {
	values map[string]string
	// err is reported after parsing: the flag package would print the value
	// with an error returned by Set.
	err error
}

// String implements flag.Value. It does not print the values.
func (p *paramValues) String() string { return "" }

// Example names the form of a value in the help text.
func (p *paramValues) Example() string { return "name=value" }

// Set implements flag.Value.
func (p *paramValues) Set(in string) error {
	name, value, ok := strings.Cut(in, "=")
	switch _, dup := p.values[name]; {
	case !ok || name == "":
		p.err = errors.New("a parameter is given as name=value")
	case dup:
		p.err = fmt.Errorf("parameter %q is given twice", name)
	default:
		if p.values == nil {
			p.values = map[string]string{}
		}
		p.values[name] = value
	}
	return nil
}

// Synopsis implements cli.Command.
func (c *RunCommand) Synopsis() string { return runSynopses[c.Func] }

// AutocompleteArgs implements cli.CommandAutocomplete.
func (c *RunCommand) AutocompleteArgs() complete.Predictor { return complete.PredictAnything }

// AutocompleteFlags implements cli.CommandAutocomplete.
func (c *RunCommand) AutocompleteFlags() complete.Flags { return c.Flags().Completions() }

// Help implements cli.Command.
func (c *RunCommand) Help() string {
	lines := []string{"Usage: hadd runbooks " + c.Func + " [options]", "", "  " + runSynopses[c.Func] + "."}
	switch c.Func {
	case "run":
		lines = append(lines,
			"",
			"  Authorize a session first and keep its session id and authorization token:",
			"",
			"    $ hadd targets authorize-session -id tssh_1234567890",
			"",
			"  Then ask for the run:",
			"",
			"    $ hadd runbooks run -id rb_1234567890 -session-id s_1234567890 -param SERVICE=api",
			"",
			"  Once another user has approved it, start it:",
			"",
			"    $ "+connectHint,
		)
	case "read-run":
		lines = append(lines, "", "  The server shows the values of a run once to each user. Only a user who has read them can approve it.")
	}
	return base.WrapForHelpText(append(lines, "", "")) + c.Flags().Help()
}

// Flags returns the flags of the subcommand.
func (c *RunCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")
	switch c.Func {
	case "run":
		f.StringVar(&base.StringVar{Name: "id", Target: &c.flagId, Usage: "The id of the runbook."})
		f.StringVar(&base.StringVar{Name: "session-id", Target: &c.flagSessionId, Usage: "Your authorized ssh session that the run happens on."})
		f.VarFlag(&base.VarFlag{Name: "param", Value: &c.flagParams, Usage: "A parameter of the runbook, as name=value. Repeat for each parameter. Approvers see the values, so do not pass secrets."})
		f.DurationVar(&base.DurationVar{Name: "ttl", Target: &c.flagTtl, Usage: "How long the request lasts, waiting and approved together. One hour by default, seven days at most."})
	case "list-runs":
		f.StringVar(&base.StringVar{Name: "scope-id", Target: &c.flagScopeId, EnvVar: "HADD_SCOPE_ID", Usage: "The project of the runs."})
	case "read-run", "approve-run", "deny-run":
		f.StringVar(&base.StringVar{Name: "id", Target: &c.flagId, Usage: "The id of the run."})
	}
	return set
}

// Run implements cli.Command.
func (c *RunCommand) Run(args []string) int {
	if _, ok := runSynopses[c.Func]; !ok {
		return cli.RunResultHelp
	}
	f := c.Flags()
	if err := f.Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	var usage string
	switch {
	case c.flagParams.err != nil:
		usage = c.flagParams.err.Error()
	case len(f.Args()) > 0:
		// The arguments are not printed: one may be a parameter value.
		usage = "unexpected arguments"
	case c.Func == "list-runs" && c.flagScopeId == "":
		usage = "-scope-id or HADD_SCOPE_ID must be passed in"
	case c.Func != "list-runs" && c.flagId == "":
		usage = "-id must be passed in"
	case c.Func == "run" && c.flagSessionId == "":
		usage = "-session-id must be passed in"
	case c.Func == "run" && c.flagTtl != 0 && (c.flagTtl < time.Second || c.flagTtl > 7*24*time.Hour):
		usage = "-ttl must be between one second and seven days"
	}
	if usage != "" {
		c.PrintCliError(fmt.Errorf("%s", usage))
		return base.CommandUserError
	}

	apiClient, err := c.Client()
	if c.WrapperCleanupFunc != nil {
		defer func() {
			if err := c.WrapperCleanupFunc(); err != nil {
				c.PrintCliError(fmt.Errorf("Error cleaning kms wrapper: %w", err))
			}
		}()
	}
	if err != nil {
		c.PrintCliError(fmt.Errorf("Error creating API client: %w", err))
		return base.CommandCliError
	}
	client := runbooks.NewClient(apiClient)

	var resp *api.Response
	var out string
	switch c.Func {
	case "run":
		result, err := client.RequestRun(c.Context, c.flagId, c.flagSessionId, c.flagParams.values, c.flagTtl)
		if err != nil {
			return c.fail(err)
		}
		resp = result.Response
		out = fmt.Sprintf("The run %s waits for another user to approve it.\nOnce approved, start it with:\n\n  %s", printable(result.RunId), connectHint)
	case "list-runs":
		result, err := client.ListRuns(c.Context, c.flagScopeId)
		if err != nil {
			return c.fail(err)
		}
		if base.Format(c.UI) == "json" {
			if ok := c.PrintJsonItems(result.Response); !ok {
				return base.CommandCliError
			}
			return base.CommandSuccess
		}
		resp, out = result.Response, runListTable(result.Items)
	case "read-run":
		result, err := client.ReadRun(c.Context, c.flagId)
		if err != nil {
			return c.fail(err)
		}
		resp, out = result.Response, runTable(result.Item)
	default:
		approve, done := true, "The run was approved."
		if c.Func == "deny-run" {
			approve, done = false, "The run was refused."
		}
		result, err := client.DecideRun(c.Context, c.flagId, approve)
		if err != nil {
			return c.fail(err)
		}
		resp, out = result.Response, done
	}

	if base.Format(c.UI) == "json" {
		if ok := c.PrintJsonItem(resp); !ok {
			return base.CommandCliError
		}
		return base.CommandSuccess
	}
	c.UI.Output(out)
	return base.CommandSuccess
}

// fail reports an error with its server or client message only.
func (c *RunCommand) fail(err error) int {
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, fmt.Sprintf("Error from controller when performing %s on runbooks", c.Func))
		return base.CommandApiError
	}
	c.PrintCliError(fmt.Errorf("Error trying to %s on runbooks: %s", c.Func, err.Error()))
	return base.CommandCliError
}

// printable removes control, line separator and formatting characters, so that
// text from the server cannot rewrite or reorder the output.
func printable(in string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, in)
}

func rows(b *strings.Builder, in [][2]string) {
	for _, row := range in {
		if row[1] != "" {
			fmt.Fprintf(b, "  %-16s %s\n", row[0]+":", printable(row[1]))
		}
	}
}

func runTable(r *runbooks.Run) string {
	var b strings.Builder
	b.WriteString("Runbook run information:\n")
	rows(&b, [][2]string{
		{"ID", r.Id},
		{"Runbook ID", r.RunbookId},
		{"Name", r.Name},
		{"Requester ID", r.RequesterId},
		{"Session ID", r.SessionId},
		{"Target ID", r.TargetId},
		{"Repository", r.Repository},
		{"Commit SHA", r.CommitSha},
		{"Script path", r.ScriptPath},
		{"Script SHA-256", r.ScriptSha256},
	})
	if len(r.Parameters) == 0 {
		b.WriteString("  No parameters.\n")
		return b.String()
	}
	params := append([]*runbooks.RunParameter(nil), r.Parameters...)
	sort.Slice(params, func(i, j int) bool { return params[i].Name < params[j].Name })
	b.WriteString("  Parameters:\n")
	for _, p := range params {
		// Values are quoted, not cleaned: the approver has to see every
		// character of what is approved.
		fmt.Fprintf(&b, "    %s = %s", printable(p.Name), strconv.Quote(p.Value))
		if p.HasDefault {
			fmt.Fprintf(&b, " (default %s)", strconv.Quote(p.DefaultValue))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func runListTable(items []*runbooks.RunSummary) string {
	if len(items) == 0 {
		return "No runbook runs found"
	}
	out := make([]string, 0, len(items))
	for _, r := range items {
		var b strings.Builder
		b.WriteString("Runbook run information:\n")
		var expires string
		if !r.ExpirationTime.IsZero() {
			expires = r.ExpirationTime.Local().Format(time.RFC1123)
		}
		rows(&b, [][2]string{
			{"ID", r.Id},
			{"Status", r.Status},
			{"Runbook ID", r.RunbookId},
			{"Requester ID", r.RequesterId},
			{"Session ID", r.SessionId},
			{"Target ID", r.TargetId},
			{"Expires", expires},
		})
		out = append(out, b.String())
	}
	return strings.Join(out, "\n")
}
