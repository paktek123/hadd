// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"flag"
	"fmt"
	"math"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/runbooks"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/cmd/common"
	"github.com/posener/complete"
)

// PinCommand is the hand-written, pin-only "runbooks create" and "runbooks
// update" command (Func is "create" or "update"). The generator cannot express
// the pinned-reference create and update, so they are written here instead.
//
// The command has no parameter, selector or script-body flag. A runbook is
// its scope, name, description, interpreter, commit SHA and script path. The
// SDK refuses an unpinned reference before sending, and the controller
// validates the rest (fail closed).
type PinCommand struct {
	*base.Command
	Func string

	flagId          string
	flagName        string
	flagDescription string
	flagScopeId     string
	flagInterpreter string
	flagCommitSha   string
	flagScriptPath  string
	flagRepository  string
	flagVersion     uint64
}

func (c *PinCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictAnything
}

func (c *PinCommand) AutocompleteFlags() complete.Flags {
	return c.Flags().Completions()
}

func (c *PinCommand) Synopsis() string {
	switch c.Func {
	case "create":
		return "Create a pinned runbook reference"
	case "update":
		return "Update the pinned reference of a runbook"
	}
	return "runbook"
}

func (c *PinCommand) Help() string {
	switch c.Func {
	case "create":
		return base.WrapForHelpText([]string{
			"Usage: hadd runbooks create [options] [args]",
			"",
			"  Create a pinned runbook definition. Example:",
			"",
			"    $ " + pinCreateExample,
			"",
			"",
		}) + c.Flags().Help()
	case "update":
		return base.WrapForHelpText([]string{
			"Usage: hadd runbooks update [options] [args]",
			"",
			"  Replace the pinned reference of a runbook. Flags left out keep their current value. Example:",
			"",
			"    $ hadd runbooks update -id rb_1234567890 -version 1 -commit-sha 89abcdef0123456789abcdef0123456789abcdef",
			"",
			"",
		}) + c.Flags().Help()
	}
	return common.HelpMap("runbook")["base"]()
}

// pinCreateExample is the create command shown in the help texts.
const pinCreateExample = "hadd runbooks create -scope-id p_1234567890 -name restart-service -interpreter sh -commit-sha 0123456789abcdef0123456789abcdef01234567 -script-path scripts/restart.sh"

// Flags returns the flags for the command. Update also takes the runbook id
// and the version it replaces.
func (c *PinCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")
	if c.Func == "update" {
		f.StringVar(&base.StringVar{
			Name:   "id",
			Target: &c.flagId,
			Usage:  "The id of the runbook to update.",
		})
		f.Uint64Var(&base.Uint64Var{
			Name:   "version",
			Target: &c.flagVersion,
			Usage:  "The version of the runbook being replaced. Required for update.",
		})
	}
	if c.Func == "create" {
		f.StringVar(&base.StringVar{
			Name:   "scope-id",
			Target: &c.flagScopeId,
			Usage:  "The scope to create the runbook in. Required for create.",
			EnvVar: "HADD_SCOPE_ID",
		})
	}
	f.StringVar(&base.StringVar{
		Name:   "name",
		Target: &c.flagName,
		Usage:  "The name of the runbook.",
	})
	f.StringVar(&base.StringVar{
		Name:   "description",
		Target: &c.flagDescription,
		Usage:  "The description of the runbook.",
	})
	f.StringVar(&base.StringVar{
		Name:   "interpreter",
		Target: &c.flagInterpreter,
		Usage:  "The interpreter that runs the script.",
	})
	f.StringVar(&base.StringVar{
		Name:   "commit-sha",
		Target: &c.flagCommitSha,
		Usage:  "The full-length lowercase hex commit SHA that pins the script.",
	})
	f.StringVar(&base.StringVar{
		Name:   "script-path",
		Target: &c.flagScriptPath,
		Usage:  "The path of the script inside the pinned commit.",
	})
	f.StringVar(&base.StringVar{
		Name:   "repository",
		Target: &c.flagRepository,
		Usage:  "A repository from the controller configuration. The controller fetches the script from it, checks it and records its hash. An empty value on update leaves the runbook unverified.",
	})
	return set
}

func (c *PinCommand) Run(args []string) int {
	switch c.Func {
	case "create", "update":
	default:
		return cli.RunResultHelp
	}

	f := c.Flags()
	if err := f.Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	if len(f.Args()) > 0 {
		c.PrintCliError(fmt.Errorf("unexpected arguments: %v", f.Args()))
		return base.CommandUserError
	}
	if c.Func == "create" && c.flagScopeId == "" {
		c.PrintCliError(fmt.Errorf("Scope ID must be passed in via -scope-id or HADD_SCOPE_ID"))
		return base.CommandUserError
	}
	if c.Func == "update" {
		if c.flagId == "" {
			c.PrintCliError(fmt.Errorf("ID must be passed in via -id"))
			return base.CommandUserError
		}
		if c.flagVersion == 0 {
			c.PrintCliError(fmt.Errorf("-version is required for update and must be the version being replaced"))
			return base.CommandUserError
		}
		if c.flagVersion > math.MaxUint32 {
			c.PrintCliError(fmt.Errorf("-version is out of range"))
			return base.CommandUserError
		}
	}

	item := &runbooks.Runbook{
		ScopeId:     c.flagScopeId,
		Name:        c.flagName,
		Description: c.flagDescription,
		Interpreter: c.flagInterpreter,
		CommitSha:   c.flagCommitSha,
		ScriptPath:  c.flagScriptPath,
		Repository:  c.flagRepository,
		Version:     uint32(c.flagVersion),
	}

	client, err := c.Client()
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
	runbooksClient := runbooks.NewClient(client)

	var resp *api.Response
	var out *runbooks.Runbook
	switch c.Func {
	case "create":
		result, err := runbooksClient.Create(c.Context, item)
		if exitCode := c.checkPinError(err); exitCode > 0 {
			return exitCode
		}
		resp, out = result.GetResponse(), result.GetItem()
	case "update":
		// The controller replaces the whole definition on update, so start
		// from the current runbook and override only the flags the user set.
		current, err := runbooksClient.Read(c.Context, c.flagId)
		if exitCode := c.checkPinError(err); exitCode > 0 {
			return exitCode
		}
		cur := current.GetItem()
		if cur == nil {
			c.PrintCliError(fmt.Errorf("Error reading runbook %q before update", c.flagId))
			return base.CommandCliError
		}
		set := map[string]bool{}
		f.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
		item = &runbooks.Runbook{
			ScopeId:     cur.ScopeId,
			Name:        cur.Name,
			Description: cur.Description,
			Interpreter: cur.Interpreter,
			CommitSha:   cur.CommitSha,
			ScriptPath:  cur.ScriptPath,
			Repository:  cur.Repository,
			Version:     uint32(c.flagVersion),
			// No flag sets these; they are sent back unchanged.
			Parameters: cur.Parameters,
			Selector:   cur.Selector,
		}
		if set["name"] {
			item.Name = c.flagName
		}
		if set["description"] {
			item.Description = c.flagDescription
		}
		if set["interpreter"] {
			item.Interpreter = c.flagInterpreter
		}
		if set["commit-sha"] {
			item.CommitSha = c.flagCommitSha
		}
		if set["script-path"] {
			item.ScriptPath = c.flagScriptPath
		}
		if set["repository"] {
			item.Repository = c.flagRepository
		}
		result, err := runbooksClient.Update(c.Context, c.flagId, item)
		if exitCode := c.checkPinError(err); exitCode > 0 {
			return exitCode
		}
		resp, out = result.GetResponse(), result.GetItem()
	}

	switch base.Format(c.UI) {
	case "table":
		c.UI.Output(printItemTable(out, resp))
	case "json":
		if ok := c.PrintJsonItem(resp); !ok {
			return base.CommandCliError
		}
	}
	return base.CommandSuccess
}

// checkPinError reports a failed create or update. Errors are printed with
// their server or client message only, never a request body.
func (c *PinCommand) checkPinError(err error) int {
	if err == nil {
		return 0
	}
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, fmt.Sprintf("Error from controller when performing %s on runbooks", c.Func))
		return base.CommandApiError
	}
	c.PrintCliError(fmt.Errorf("Error trying to %s runbooks: %s", c.Func, err.Error()))
	return base.CommandCliError
}

// hasSelector reports whether s selects anything. The controller always sends
// a selector object, empty when the runbook has none.
func hasSelector(s *runbooks.RunbookTargetSelector) bool {
	return s != nil && (s.AllTargets || len(s.TargetIds) > 0 || len(s.ScopeIds) > 0)
}
