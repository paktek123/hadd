// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accountscmd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/hashicorp/go-secure-stdlib/password"
	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/accounts"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

var (
	_ cli.Command             = (*MfaCommand)(nil)
	_ cli.CommandAutocomplete = (*MfaCommand)(nil)
)

// MfaCommand enrols or removes the caller's own second factor. Passwords and
// codes are only typed, so that they cannot end up in a shell history.
type MfaCommand struct {
	*base.Command

	// Func is "enrol-mfa", "remove-mfa" or "reset-mfa".
	Func string
}

func (c *MfaCommand) Synopsis() string {
	if c.Func == "reset-mfa" {
		return "Remove the second factor of a user who lost it"
	}
	if c.Func == "remove-mfa" {
		return "Remove the second factor of your password account"
	}
	return "Add a second factor to your password account"
}

func (c *MfaCommand) Help() string {
	return base.WrapForHelpText([]string{
		"Usage: hadd accounts " + c.Func + " -id <account id>",
		"",
		"  " + c.Synopsis() + ". " + c.who(),
		"",
		"",
	}) + c.Flags().Help()
}

func (c *MfaCommand) who() string {
	if c.Func == "reset-mfa" {
		return "This needs a grant that names reset-mfa; actions=* does not include it."
	}
	return "Only the owner of the account can do this. The command prompts for the password and the code, so it needs a terminal."
}

func (c *MfaCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient)
	f := set.NewFlagSet("Command Options")
	f.StringVar(&base.StringVar{
		Name:   "id",
		Target: &c.FlagId,
		Usage:  "The id of the password account.",
	})
	return set
}

func (c *MfaCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

func (c *MfaCommand) AutocompleteFlags() complete.Flags { return c.Flags().Completions() }

func (c *MfaCommand) Run(args []string) int {
	if err := c.Flags().Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	if c.FlagId == "" {
		c.PrintCliError(errors.New("ID must be passed in via -id"))
		return base.CommandUserError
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
	aClient := accounts.NewClient(client)

	if c.Func == "reset-mfa" {
		if err := aClient.ResetMfa(c.Context, c.FlagId); err != nil {
			return c.fail(err)
		}
		c.UI.Output("The second factor was removed. The account can log in with its password alone.")
		return base.CommandSuccess
	}

	pw, err := readHidden("Please enter your password (it will be hidden): ")
	if err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}

	if c.Func == "remove-mfa" {
		value, err := readHidden("Please enter the code from your authenticator app, or a recovery code (it will be hidden): ")
		if err != nil {
			c.PrintCliError(err)
			return base.CommandUserError
		}
		code, recoveryCode := splitSecondFactor(value)
		if err := aClient.RemoveMfa(c.Context, c.FlagId, pw, code, recoveryCode); err != nil {
			return c.fail(err)
		}
		c.UI.Output("The second factor was removed.")
		return base.CommandSuccess
	}

	enrolment, err := aClient.StartMfaEnrolment(c.Context, c.FlagId, pw)
	if err != nil {
		return c.fail(err)
	}
	c.UI.Output("Add this secret to your authenticator app. It is not shown again.\n")
	c.UI.Output("  Secret: " + enrolment.Secret)
	c.UI.Output("  URL:    " + enrolment.Url + "\n")
	code, err := readHidden("Please enter the code the app shows (it will be hidden): ")
	if err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	recoveryCodes, err := aClient.ConfirmMfaEnrolment(c.Context, c.FlagId, pw, code)
	if err != nil {
		return c.fail(err)
	}
	c.UI.Output("The second factor is active. Store these recovery codes somewhere safe. Each works once and they are not shown again.\n")
	for _, r := range recoveryCodes {
		c.UI.Output("  " + r)
	}
	return base.CommandSuccess
}

func (c *MfaCommand) fail(err error) int {
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, "Error from controller")
		return base.CommandApiError
	}
	c.PrintCliError(err)
	return base.CommandCliError
}

func readHidden(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	value, err := password.Read(os.Stdin)
	fmt.Fprint(os.Stderr, "\n")
	if err != nil {
		return "", errors.New("Could not read the value: this command needs a terminal")
	}
	return strings.TrimSpace(value), nil
}

// splitSecondFactor treats six digits as an authenticator code and anything
// else as a recovery code.
func splitSecondFactor(value string) (code, recoveryCode string) {
	if len(value) == 6 && strings.Trim(value, "0123456789") == "" {
		return value, ""
	}
	return "", value
}
