// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package managedgroupscmd

import (
	"fmt"

	"github.com/hashicorp/go-bexpr"
	"github.com/paktek123/hadd/api/managedgroups"
	"github.com/paktek123/hadd/internal/cmd/base"
)

func init() {
	extraSamlFlagsFunc = extraSamlFlagsFuncImpl
	extraSamlActionsFlagsMapFunc = extraSamlActionsFlagsMapFuncImpl
	extraSamlFlagsHandlingFunc = extraSamlFlagsHandlingFuncImpl
}

func extraSamlActionsFlagsMapFuncImpl() map[string][]string {
	return map[string][]string{
		"create": {filterFlagName},
		"update": {filterFlagName},
	}
}

type extraSamlCmdVars struct {
	flagFilter string
}

func (c *SamlCommand) extraSamlHelpFunc(helpMap map[string]func() string) string {
	var helpStr string
	switch c.Func {
	case "create":
		helpStr = base.WrapForHelpText([]string{
			"Usage: hadd managed-groups create saml [options] [args]",
			"",
			"  Create a saml-type managed group. Example:",
			"",
			`    $ hadd managed-groups create saml -filter '"admins" in "/groups"' -description "SAML managed group for ProdOps"`,
			"",
			"",
		})

	case "update":
		helpStr = base.WrapForHelpText([]string{
			"Usage: hadd managed-groups update saml [options] [args]",
			"",
			"  Update a saml-type managed group given its ID. Example:",
			"",
			`    $ hadd managed-groups update saml -id mgsaml_1234567890 -name "devops" -description "SAML managed group for DevOps"`,
			"",
			"",
		})
	}
	return helpStr + c.Flags().Help()
}

func extraSamlFlagsFuncImpl(c *SamlCommand, _ *base.FlagSets, f *base.FlagSet) {
	for _, name := range flagsSamlMap[c.Func] {
		switch name {
		case "filter":
			f.StringVar(&base.StringVar{
				Name:   filterFlagName,
				Target: &c.flagFilter,
				Usage:  "The filter defining the criteria against which the groups of an account's SAML assertion, at \"/groups\", are evaluated to determine membership at sign-in.",
			})
		}
	}
}

func extraSamlFlagsHandlingFuncImpl(c *SamlCommand, _ *base.FlagSets, opts *[]managedgroups.Option) bool {
	switch c.flagFilter {
	case "null":
		c.UI.Error("Filter must be defined, and cannot be cleared.")
		return false

	case "":
		if c.Func == "create" {
			c.UI.Error("The -filter flag must be provided when creating a managed group.")
			return false
		}

	default:
		_, err := bexpr.CreateEvaluator(c.flagFilter)
		if err != nil {
			c.UI.Error(fmt.Sprintf("Error when parsing filter to check validity: %v", err))
			return false
		}
		*opts = append(*opts, managedgroups.WithAttributes(map[string]any{filterFlagName: c.flagFilter}))
	}

	return true
}
