// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailreviewscmd is the "hadd guardrail-reviews" command.
package guardrailreviewscmd

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/guardrailreviews"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

// Command is "hadd guardrail-reviews" and its list, read, approve and deny
// subcommands, named by Func.
type Command struct {
	*base.Command
	Func string

	flagId      string
	flagScopeId string
	// flagRunEvenIfBlocked is only a flag of approve.
	flagRunEvenIfBlocked bool
}

var synopses = map[string]string{
	"":        "Decide the commands that guardrails hold for review",
	"list":    "List the pending command reviews of a project",
	"read":    "Read a command review and its command",
	"approve": "Approve a command review",
	"deny":    "Deny a command review",
}

// Synopsis implements cli.Command.
func (c *Command) Synopsis() string { return synopses[c.Func] }

// AutocompleteArgs implements cli.CommandAutocomplete.
func (c *Command) AutocompleteArgs() complete.Predictor { return complete.PredictAnything }

// AutocompleteFlags implements cli.CommandAutocomplete.
func (c *Command) AutocompleteFlags() complete.Flags { return c.Flags().Completions() }

// Help implements cli.Command.
func (c *Command) Help() string {
	if c.Func == "" {
		return base.WrapForHelpText([]string{
			"Usage: hadd guardrail-reviews [sub command] [options] [args]",
			"",
			"  A command review is a command that a guardrail rule holds back until another user approves it.",
			"",
			"    $ hadd guardrail-reviews list -scope-id p_1234567890",
			"",
			"  Please see the subcommand help for detailed usage information.",
		})
	}
	return base.WrapForHelpText([]string{
		"Usage: hadd guardrail-reviews " + c.Func + " [options]", "", "  " + synopses[c.Func] + ".", "", "",
	}) + c.Flags().Help()
}

// Flags returns the flags of the subcommand.
func (c *Command) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")
	switch c.Func {
	case "list":
		f.StringVar(&base.StringVar{Name: "scope-id", Target: &c.flagScopeId, EnvVar: "HADD_SCOPE_ID", Usage: "The project of the reviews."})
	case "read", "approve", "deny":
		f.StringVar(&base.StringVar{Name: "id", Target: &c.flagId, Usage: "The id of the review."})
	}
	if c.Func == "approve" {
		f.BoolVar(&base.BoolVar{Name: "run-even-if-blocked", Target: &c.flagRunEvenIfBlocked, Usage: "Run even though it's blocked: the command also runs if the AI analyzer rates it block when it is run again. Only for reviews of analyzer rules."})
	}
	return set
}

// Run implements cli.Command.
func (c *Command) Run(args []string) int {
	if c.Func == "" {
		return cli.RunResultHelp
	}
	f := c.Flags()
	if err := f.Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	switch {
	case len(f.Args()) > 0:
		c.PrintCliError(fmt.Errorf("unexpected arguments: %v", f.Args()))
		return base.CommandUserError
	case c.Func == "list" && c.flagScopeId == "":
		c.PrintCliError(fmt.Errorf("-scope-id or HADD_SCOPE_ID must be passed in"))
		return base.CommandUserError
	case c.Func != "list" && c.flagId == "":
		c.PrintCliError(fmt.Errorf("-id must be passed in"))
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
	client := guardrailreviews.NewClient(apiClient)

	var resp *api.Response
	var out string
	switch c.Func {
	case "list":
		result, err := client.List(c.Context, c.flagScopeId)
		if err != nil {
			return c.fail(err)
		}
		if base.Format(c.UI) == "json" {
			if ok := c.PrintJsonItems(result.Response); !ok {
				return base.CommandCliError
			}
			return base.CommandSuccess
		}
		resp, out = result.Response, listTable(result.Items)
	case "read":
		result, err := client.Read(c.Context, c.flagId)
		if err != nil {
			return c.fail(err)
		}
		resp, out = result.Response, itemTable(result.Item)
	case "approve", "deny":
		var result *guardrailreviews.Result
		var done string
		switch {
		case c.Func == "deny":
			result, err = client.Deny(c.Context, c.flagId)
			done = "The review was denied."
		case c.flagRunEvenIfBlocked:
			result, err = client.Approve(c.Context, c.flagId, guardrailreviews.WithRunEvenIfBlocked())
			done = "The review was approved. The command runs even if it is rated block."
		default:
			result, err = client.Approve(c.Context, c.flagId)
			done = "The review was approved."
		}
		if err != nil {
			return c.fail(err)
		}
		resp, out = result.Response, done
	default:
		c.PrintCliError(fmt.Errorf("unknown subcommand %q", c.Func))
		return base.CommandCliError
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
func (c *Command) fail(err error) int {
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, fmt.Sprintf("Error from controller when performing %s on guardrail reviews", c.Func))
		return base.CommandApiError
	}
	c.PrintCliError(fmt.Errorf("Error trying to %s guardrail reviews: %s", c.Func, err.Error()))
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

func itemTable(r *guardrailreviews.Review) string {
	var b strings.Builder
	b.WriteString("Guardrail review information:\n")
	for _, row := range [][2]string{
		{"ID", r.Id},
		{"Scope ID", r.ScopeId},
		{"Rule ID", r.RuleId},
		{"Target ID", r.TargetId},
		{"Requester ID", r.RequesterId},
		{"Expires", expires(r.ExpireTime)},
	} {
		if row[1] != "" {
			fmt.Fprintf(&b, "  %-14s %s\n", row[0]+":", printable(row[1]))
		}
	}
	if r.Command != "" {
		// Every line is indented, so that a command cannot pass for a field.
		b.WriteString("  Command:\n")
		for _, line := range strings.Split(r.Command, "\n") {
			fmt.Fprintf(&b, "    | %s\n", printable(line))
		}
	}
	if r.CommandMasked {
		b.WriteString("  Part of the command is masked, so this review can only be denied.\n")
	}
	return b.String()
}

func expires(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format(time.RFC1123)
}

func listTable(items []*guardrailreviews.Review) string {
	if len(items) == 0 {
		return "No pending guardrail reviews found"
	}
	out := make([]string, 0, len(items))
	for _, r := range items {
		out = append(out, itemTable(r))
	}
	return strings.Join(out, "\n")
}
