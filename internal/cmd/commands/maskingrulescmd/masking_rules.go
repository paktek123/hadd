// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package maskingrulescmd is the "hadd masking-rules" command.
package maskingrulescmd

import (
	"flag"
	"fmt"
	"math"
	"strings"
	"unicode"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/maskingrules"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

// Command is "hadd masking-rules" and its create, read, list, update and
// delete subcommands, named by Func.
type Command struct {
	*base.Command
	Func string

	flagId          string
	flagScopeId     string
	flagName        string
	flagDescription string
	flagDetector    string
	flagRegex       string
	flagReplacement string
	flagTargetIds   []string
	flagEnabled     bool
	flagVersion     uint64
}

var synopses = map[string]string{
	"":       "Manage stored masking rules",
	"create": "Create a masking rule",
	"read":   "Read a masking rule",
	"list":   "List the masking rules of a scope",
	"update": "Update a masking rule",
	"delete": "Delete a masking rule",
}

const createExample = "hadd masking-rules create -scope-id p_1234567890 -name no-ssn -detector us_ssn -target-id tssh_1234567890"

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
			"Usage: hadd masking-rules [sub command] [options] [args]",
			"",
			"  Stored masking rules redact matching text in what a target sends back.",
			"",
			"    $ " + createExample,
			"",
			"  Please see the subcommand help for detailed usage information.",
		})
	}
	lines := []string{"Usage: hadd masking-rules " + c.Func + " [options]", "", "  " + synopses[c.Func] + "."}
	switch c.Func {
	case "create":
		lines = append(lines, "", "    $ "+createExample)
	case "update":
		lines = append(lines, "", "  Flags left out keep their current value.", "",
			"    $ hadd masking-rules update -id mkr_1234567890 -version 1 -enabled=false")
	}
	return base.WrapForHelpText(append(lines, "", "")) + c.Flags().Help()
}

// Flags returns the flags of the subcommand.
func (c *Command) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")
	str := func(name, usage string, target *string) {
		f.StringVar(&base.StringVar{Name: name, Usage: usage, Target: target})
	}
	switch c.Func {
	case "read", "update", "delete":
		str("id", "The id of the rule.", &c.flagId)
	case "create", "list":
		f.StringVar(&base.StringVar{Name: "scope-id", Target: &c.flagScopeId, EnvVar: "HADD_SCOPE_ID", Usage: "The scope that owns the rules."})
	}
	switch c.Func {
	case "update", "delete":
		f.Uint64Var(&base.Uint64Var{Name: "version", Target: &c.flagVersion, Usage: "The version of the rule being changed. Required."})
	}
	switch c.Func {
	case "create", "update":
		str("name", "The name of the rule.", &c.flagName)
		str("description", "The description of the rule.", &c.flagDescription)
		str("detector", `What to redact: "credit_card", "iban", "email", "aws_access_key", "jwt", "private_key", "github_token", "slack_token", "us_ssn" or "regex".`, &c.flagDetector)
		str("regex", `The RE2 pattern of a "regex" rule.`, &c.flagRegex)
		str("replacement", "The text written instead of a match.", &c.flagReplacement)
		f.StringSliceVar(&base.StringSliceVar{Name: "target-id", Target: &c.flagTargetIds, Usage: "An ssh target with an injected credential, or an http, postgres or mysql target, that the rule applies to. May be given several times."})
		f.BoolVar(&base.BoolVar{Name: "enabled", Target: &c.flagEnabled, Default: true, Usage: "Whether sessions apply the rule."})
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
	var missing string
	switch {
	case len(f.Args()) > 0:
		c.PrintCliError(fmt.Errorf("unexpected arguments: %v", f.Args()))
		return base.CommandUserError
	case (c.Func == "read" || c.Func == "update" || c.Func == "delete") && c.flagId == "":
		missing = "-id"
	case (c.Func == "create" || c.Func == "list") && c.flagScopeId == "":
		missing = "-scope-id or HADD_SCOPE_ID"
	case (c.Func == "update" || c.Func == "delete") && (c.flagVersion == 0 || c.flagVersion > math.MaxUint32):
		missing = "-version, the version of the rule being changed,"
	}
	if missing != "" {
		c.PrintCliError(fmt.Errorf("%s must be passed in", missing))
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
	client := maskingrules.NewClient(apiClient)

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
	case "delete":
		result, err := client.Delete(c.Context, c.flagId, uint32(c.flagVersion))
		if err != nil {
			return c.fail(err)
		}
		resp, out = result.Response, "The delete operation completed successfully."
	default:
		var result *maskingrules.Result
		switch c.Func {
		case "read":
			result, err = client.Read(c.Context, c.flagId)
		case "create":
			result, err = client.Create(c.Context, c.apply(&maskingrules.Rule{
				ScopeId: c.flagScopeId, Enabled: true,
			}, f))
		case "update":
			// The controller replaces the whole rule, so start from the
			// current one and change only what a flag sets.
			var current *maskingrules.Result
			if current, err = client.Read(c.Context, c.flagId); err == nil {
				next := c.apply(current.Item, f)
				next.Version = uint32(c.flagVersion)
				result, err = client.Update(c.Context, c.flagId, next)
			}
		}
		if err != nil {
			return c.fail(err)
		}
		resp, out = result.Response, itemTable(result.Item)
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

// apply sets on item the flags the user passed.
func (c *Command) apply(item *maskingrules.Rule, f *base.FlagSets) *maskingrules.Rule {
	f.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "name":
			item.Name = c.flagName
		case "description":
			item.Description = c.flagDescription
		case "detector":
			item.Detector = c.flagDetector
			// A built-in detector takes no pattern.
			if c.flagDetector != "regex" {
				item.Regex = ""
			}
		case "regex":
			item.Regex = c.flagRegex
		case "replacement":
			item.Replacement = c.flagReplacement
		case "target-id":
			item.TargetIds = c.flagTargetIds
		case "enabled":
			item.Enabled = c.flagEnabled
		}
	})
	return item
}

// fail reports an error with its server or client message only, never a
// request body.
func (c *Command) fail(err error) int {
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, fmt.Sprintf("Error from controller when performing %s on masking rules", c.Func))
		return base.CommandApiError
	}
	c.PrintCliError(fmt.Errorf("Error trying to %s masking rules: %s", c.Func, err.Error()))
	return base.CommandCliError
}

// printable removes control and bidirectional override characters from stored
// text, so that it cannot rewrite the output. Line breaks and tabs, which a
// pattern or replacement may hold, are shown escaped.
func printable(in string) string {
	in = strings.NewReplacer("\r", `\r`, "\n", `\n`, "\t", `\t`).Replace(in)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, in)
}

func itemTable(r *maskingrules.Rule) string {
	var b strings.Builder
	b.WriteString("Masking rule information:\n")
	for _, row := range [][2]string{
		{"ID", r.Id},
		{"Scope ID", r.ScopeId},
		{"Name", r.Name},
		{"Description", r.Description},
		{"Detector", r.Detector},
		{"Regex", r.Regex},
		{"Replacement", r.Replacement},
		{"Target IDs", strings.Join(r.TargetIds, ", ")},
		{"Enabled", fmt.Sprint(r.Enabled)},
		{"Version", fmt.Sprint(r.Version)},
	} {
		if row[1] != "" {
			fmt.Fprintf(&b, "  %-13s %s\n", row[0]+":", printable(row[1]))
		}
	}
	return b.String()
}

func listTable(items []*maskingrules.Rule) string {
	if len(items) == 0 {
		return "No masking rules found"
	}
	out := make([]string, 0, len(items))
	for _, r := range items {
		out = append(out, itemTable(r))
	}
	return strings.Join(out, "\n")
}
