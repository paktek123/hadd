// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authenticate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/hashicorp/cap/util"
	"github.com/mitchellh/cli"
	"github.com/mitchellh/go-wordwrap"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/posener/complete"
)

var (
	_ cli.Command             = (*SamlCommand)(nil)
	_ cli.CommandAutocomplete = (*SamlCommand)(nil)
)

type SamlCommand struct {
	*base.Command

	parsedOpts base.Options
}

func (c *SamlCommand) Synopsis() string {
	return wordwrap.WrapString("Invoke the SAML auth method to authenticate with hadd", base.TermWidth)
}

func (c *SamlCommand) Help() string {
	return base.WrapForHelpText([]string{
		"Usage: hadd authenticate saml [options] [args]",
		"",
		"  Sign in through your identity provider in a browser. The command shows a code that the browser page asks for. Example:",
		"",
		`    $ hadd authenticate saml -auth-method-id amsaml_1234567890`,
		"",
		"",
	}) + c.Flags().Help()
}

func (c *SamlCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")

	f.StringVar(&base.StringVar{
		Name:   "auth-method-id",
		EnvVar: "HADD_AUTH_METHOD_ID",
		Target: &c.FlagAuthMethodId,
		Usage:  "The auth-method resource to use for the operation",
	})
	if !c.parsedOpts.WithSkipScopeIdFlag {
		f.StringVar(&base.StringVar{
			Name:   "scope-id",
			EnvVar: "HADD_SCOPE_ID",
			Target: &c.FlagScopeId,
			Usage:  "The scope ID to use for the operation.",
		})
	}
	return set
}

func (c *SamlCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictAnything
}

func (c *SamlCommand) AutocompleteFlags() complete.Flags {
	return c.Flags().Completions()
}

// samlStart is the answer to the start of a SAML login.
type samlStart struct {
	AuthUrl string `json:"auth_url"`
	TokenId string `json:"token_id"`
	Code    string `json:"code"`
}

func (c *SamlCommand) Run(args []string) int {
	c.parsedOpts = base.GetOpts(c.Opts...)
	f := c.Flags()
	if err := f.Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}

	client, err := c.Client(base.WithNoTokenScope(), base.WithNoTokenValue())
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
	aClient := authmethods.NewClient(client)

	if c.FlagAuthMethodId == "" {
		if c.FlagScopeId == "" {
			c.FlagScopeId = scope.Global.String()
		}
		pri, err := getPrimaryAuthMethodId(c.Context, aClient, c.FlagScopeId, globals.SamlAuthMethodPrefix)
		if err != nil {
			c.PrintCliError(err)
			return base.CommandUserError
		}
		c.FlagAuthMethodId = pri
	}

	result, err := aClient.Authenticate(c.Context, c.FlagAuthMethodId, "start", nil)
	if err != nil {
		return c.failed("authentication start", err)
	}
	start := new(samlStart)
	if err := json.Unmarshal(result.GetRawAttributes(), start); err != nil {
		c.PrintCliError(fmt.Errorf("Error trying to decode authenticate start response: %w", err))
		return base.CommandCliError
	}
	// The URL is handed to the operating system: only open a web page.
	if u, err := url.Parse(start.AuthUrl); err != nil || u.Scheme != "https" || u.Host == "" || start.Code == "" || start.TokenId == "" {
		c.PrintCliError(errors.New("The controller returned an unusable authentication start response."))
		return base.CommandCliError
	}

	// The code is needed in the browser, so it is shown with every format, on
	// stderr when stdout is for a program.
	show := c.UI.Output
	if base.Format(c.UI) != "table" {
		show = c.UI.Warn
	}
	show("Opening the authentication URL in your browser:")
	show(start.AuthUrl)
	show(fmt.Sprintf("Type this code on the confirmation page: %s", start.Code))
	if err := util.OpenURL(start.AuthUrl); err != nil {
		c.UI.Warn(fmt.Sprintf("Unable to open a browser (%s). Open the URL above yourself.", err))
	}

	for {
		select {
		case <-c.Context.Done():
			c.PrintCliError(errors.New("Command canceled."))
			return base.CommandCliError
		case <-time.After(1500 * time.Millisecond):
		}
		result, err = aClient.Authenticate(c.Context, c.FlagAuthMethodId, "token", map[string]any{"token_id": start.TokenId})
		if err != nil {
			return c.failed("authentication token fetch", err)
		}
		if result.GetResponse().StatusCode() != http.StatusAccepted {
			return saveAndOrPrintToken(c.Command, result, c.Opts...)
		}
	}
}

func (c *SamlCommand) failed(what string, err error) int {
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, "Error from controller when performing "+what)
		return base.CommandApiError
	}
	c.PrintCliError(fmt.Errorf("Error trying to perform %s: %w", what, err))
	return base.CommandCliError
}
