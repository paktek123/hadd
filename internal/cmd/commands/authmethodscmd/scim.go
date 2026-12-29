// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethodscmd

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

var (
	_ cli.Command             = (*ScimCommand)(nil)
	_ cli.CommandAutocomplete = (*ScimCommand)(nil)
)

// ScimCommand manages the SCIM tokens of an OIDC or LDAP auth method.
type ScimCommand struct {
	*base.Command

	// Func is "create-scim-token", "list-scim-tokens" or "revoke-scim-token".
	Func string

	flagLifetime time.Duration
	flagTokenId  string
}

func (c *ScimCommand) Synopsis() string {
	switch c.Func {
	case "create-scim-token":
		return "Create a token for an identity provider to provision users and groups with SCIM"
	case "revoke-scim-token":
		return "Revoke a SCIM token at once"
	}
	return "List the SCIM tokens of an auth method"
}

func (c *ScimCommand) Help() string {
	return base.WrapForHelpText([]string{
		"Usage: hadd auth-methods " + c.Func + " -id <OIDC or LDAP auth method id>",
		"",
		"  " + c.Synopsis() + ". This needs a grant that names " + c.Func + "; actions=* does not include it.",
		"",
		"",
	}) + c.Flags().Help()
}

func (c *ScimCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")
	f.StringVar(&base.StringVar{
		Name:   "id",
		Target: &c.FlagId,
		Usage:  "The id of the OIDC or LDAP auth method.",
	})
	switch c.Func {
	case "create-scim-token":
		f.DurationVar(&base.DurationVar{
			Name:   "lifetime",
			Target: &c.flagLifetime,
			Usage:  `How long the token works, such as "720h". At most 365 days; 90 days when not set.`,
		})
	case "revoke-scim-token":
		f.StringVar(&base.StringVar{
			Name:   "token-id",
			Target: &c.flagTokenId,
			Usage:  "The id of the token to revoke.",
		})
	}
	return set
}

func (c *ScimCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

func (c *ScimCommand) AutocompleteFlags() complete.Flags { return c.Flags().Completions() }

func (c *ScimCommand) Run(args []string) int {
	if err := c.Flags().Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	if c.FlagId == "" {
		c.PrintCliError(errors.New("ID must be passed in via -id"))
		return base.CommandUserError
	}
	if c.Func == "revoke-scim-token" && c.flagTokenId == "" {
		c.PrintCliError(errors.New("Token ID must be passed in via -token-id"))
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
	amClient := authmethods.NewClient(client)

	switch c.Func {
	case "create-scim-token":
		res, err := amClient.CreateScimToken(c.Context, c.FlagId, c.flagLifetime)
		if err != nil {
			return c.fail(err)
		}
		return c.print(res.GetResponse(), []string{
			"The token is not shown again. Give it and the base URL to your identity provider.",
			"",
			"  Token ID: " + res.TokenId,
			"  Token:    " + res.Token,
			"  Base URL: " + res.BaseUrl,
			"  Expires:  " + res.ExpirationTime.Local().Format(time.RFC1123),
		})
	case "revoke-scim-token":
		if err := amClient.RevokeScimToken(c.Context, c.FlagId, c.flagTokenId); err != nil {
			return c.fail(err)
		}
		if base.Format(c.UI) == "json" {
			c.UI.Output("{}")
		} else {
			c.UI.Output("The token was revoked.")
		}
		return base.CommandSuccess
	}

	res, err := amClient.ListScimTokens(c.Context, c.FlagId)
	if err != nil {
		return c.fail(err)
	}
	if len(res.Tokens) == 0 {
		return c.print(res.GetResponse(), []string{"No SCIM tokens found"})
	}
	lines := []string{"Base URL: " + res.BaseUrl, ""}
	for _, t := range res.Tokens {
		state := "active"
		switch {
		case !t.RevokedTime.IsZero():
			state = "revoked"
		case !t.ExpirationTime.After(time.Now()):
			state = "expired"
		}
		lines = append(lines,
			"  ID:      "+t.Id,
			"    State:   "+state,
			"    Created: "+t.CreatedTime.Local().Format(time.RFC1123),
			"    Expires: "+t.ExpirationTime.Local().Format(time.RFC1123),
		)
	}
	return c.print(res.GetResponse(), lines)
}

func (c *ScimCommand) print(resp *api.Response, table []string) int {
	if base.Format(c.UI) == "json" {
		if ok := c.PrintJsonItem(resp); !ok {
			return base.CommandCliError
		}
		return base.CommandSuccess
	}
	c.UI.Output(strings.Join(table, "\n"))
	return base.CommandSuccess
}

func (c *ScimCommand) fail(err error) int {
	if apiErr := api.AsServerError(err); apiErr != nil {
		c.PrintApiError(apiErr, "Error from controller")
		return base.CommandApiError
	}
	c.PrintCliError(err)
	return base.CommandCliError
}
