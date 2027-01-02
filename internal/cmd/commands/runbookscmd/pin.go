// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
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
// The command has no script-body flag: a runbook only references its script.
// Parameters and the target selector are given as JSON. The SDK refuses an
// unpinned reference before sending, and the controller validates the rest
// (fail closed).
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

	flagParameters     string
	flagTargetSelector string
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
	f.StringVar(&base.StringVar{
		Name:   "parameters",
		Target: &c.flagParameters,
		Usage:  `The parameters of the runbook as a JSON list, or "file://path" or "env://NAME" holding one, such as [{"name":"service","type":"string","required":true,"regex":"[a-z]+"}]. It replaces all parameters; [] removes them.`,
	})
	f.StringVar(&base.StringVar{
		Name:   "target-selector",
		Target: &c.flagTargetSelector,
		Usage:  `The targets the runbook applies to as a JSON object with target_ids, scope_ids or all_targets, or "file://path" or "env://NAME" holding one. It replaces the selector; {} removes it.`,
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

	// Parsed before any request, so a mistake changes nothing.
	var parameters []*runbooks.RunbookParameter
	var selector *runbooks.RunbookTargetSelector
	var parametersSet, selectorSet bool
	f.Visit(func(fl *flag.Flag) {
		parametersSet = parametersSet || fl.Name == "parameters"
		selectorSet = selectorSet || fl.Name == "target-selector"
	})
	if parametersSet {
		var err error
		if parameters, err = decodeParameters(c.flagParameters); err != nil {
			c.PrintCliError(fmt.Errorf("-parameters: %w", err))
			return base.CommandUserError
		}
	}
	if selectorSet {
		if err := decodeJsonFlag(c.flagTargetSelector, &selector); err != nil {
			c.PrintCliError(fmt.Errorf("-target-selector: %w", err))
			return base.CommandUserError
		}
	}

	item := &runbooks.Runbook{
		Parameters:  parameters,
		Selector:    selector,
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
			// Sent back unchanged unless their flag was given.
			Parameters: cur.Parameters,
			Selector:   cur.Selector,
		}
		if parametersSet {
			item.Parameters = parameters
		}
		if selectorSet {
			item.Selector = selector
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

// decodeJsonFlag reads a JSON flag value, given directly or by file:// or
// env://, into out. Unknown fields, null and trailing text are refused, so a
// misspelled restriction is never silently dropped.
func decodeJsonFlag(value string, out any) error {
	raw, err := parseutil.ParsePath(value)
	if err != nil && !errors.Is(err, parseutil.ErrNotAUrl) {
		return fmt.Errorf("cannot read the value: %w", err)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return errors.New("a JSON value is required")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("text after the JSON value")
	}
	return nil
}

// decodeParameters reads the -parameters value. An int parameter must state
// both bounds: the SDK sends 0 for a bound that is not set.
func decodeParameters(value string) ([]*runbooks.RunbookParameter, error) {
	var raw []json.RawMessage
	if err := decodeJsonFlag(value, &raw); err != nil {
		return nil, err
	}
	out := make([]*runbooks.RunbookParameter, 0, len(raw))
	for _, r := range raw {
		var p *runbooks.RunbookParameter
		var keys map[string]json.RawMessage
		if err := decodeJsonFlag(string(r), &p); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(r, &keys); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		if p.Type == "int" && (keys["min"] == nil || keys["max"] == nil) {
			return nil, errors.New("an int parameter needs min and max")
		}
		out = append(out, p)
	}
	return out, nil
}

// hasSelector reports whether s selects anything. The controller always sends
// a selector object, empty when the runbook has none.
func hasSelector(s *runbooks.RunbookTargetSelector) bool {
	return s != nil && (s.AllTargets || len(s.TargetIds) > 0 || len(s.ScopeIds) > 0)
}
