// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethodscmd

import (
	"errors"
	"fmt"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/internal/cmd/base"
)

func init() {
	extraSamlSynopsisFunc = extraSamlSynopsisFuncImpl
	extraSamlActionsFlagsMapFunc = extraSamlActionsFlagsMapFuncImpl
	extraSamlFlagsFunc = extraSamlFlagsFuncImpl
	extraSamlFlagsHandlingFunc = extraSamlFlagHandlingFuncImpl
	executeExtraSamlActions = executeExtraSamlActionsImpl
}

type extraSamlCmdVars struct {
	flagState           string
	flagApiUrlPrefix    string
	flagIdpMetadata     string
	flagGroupsAttribute string
}

const (
	idpMetadataFlagName     = "idp-metadata"
	groupsAttributeFlagName = "groups-attribute"
)

func extraSamlSynopsisFuncImpl(c *SamlCommand) string {
	if c.Func == "change-state" {
		return "Change the active and visibility state of a saml-type auth method"
	}
	return ""
}

func extraSamlActionsFlagsMapFuncImpl() map[string][]string {
	return map[string][]string{
		"create":       {apiUrlPrefixFlagName, idpMetadataFlagName, groupsAttributeFlagName},
		"change-state": {idFlagName, stateFlagName, "version"},
	}
}

func extraSamlFlagsFuncImpl(c *SamlCommand, set *base.FlagSets, _ *base.FlagSet) {
	f := set.NewFlagSet("SAML Auth Method Options")
	for _, name := range flagsSamlMap[c.Func] {
		switch name {
		case apiUrlPrefixFlagName:
			f.StringVar(&base.StringVar{
				Name:   apiUrlPrefixFlagName,
				Target: &c.flagApiUrlPrefix,
				Usage:  "The public https address of the API. The URLs to configure at the identity provider are built from it.",
			})
		case idpMetadataFlagName:
			f.StringVar(&base.StringVar{
				Name:   idpMetadataFlagName,
				Target: &c.flagIdpMetadata,
				Usage:  `The SAML metadata XML of the identity provider, usually as "file://<path>".`,
			})
		case groupsAttributeFlagName:
			f.StringVar(&base.StringVar{
				Name:   groupsAttributeFlagName,
				Target: &c.flagGroupsAttribute,
				Usage:  "The assertion attribute holding the user's groups, for managed groups.",
			})
		case stateFlagName:
			f.StringVar(&base.StringVar{
				Name:   stateFlagName,
				Target: &c.flagState,
				Usage:  `The desired state: "inactive", "active-private" or "active-public".`,
			})
		}
	}
}

func (c *SamlCommand) extraSamlHelpFunc(map[string]func() string) string {
	var help []string
	switch c.Func {
	case "create":
		help = []string{
			"Usage: hadd auth-methods create saml [options] [args]",
			"",
			"  Create a saml-type auth method. It is created inactive. Example:",
			"",
			`    $ hadd auth-methods create saml -scope-id o_1234567890 -api-url-prefix https://hadd.example.com -idp-metadata file://metadata.xml`,
			"",
			"",
		}
	case "change-state":
		help = []string{
			"Usage: hadd auth-methods change-state saml [options] [args]",
			"",
			"  Change the state of a saml-type auth method given its ID. Example:",
			"",
			`    $ hadd auth-methods change-state saml -id amsaml_1234567890 -state active-private`,
			"",
			"",
		}
	}
	return base.WrapForHelpText(help) + c.Flags().Help()
}

func extraSamlFlagHandlingFuncImpl(c *SamlCommand, _ *base.FlagSets, opts *[]authmethods.Option) bool {
	if c.flagApiUrlPrefix != "" {
		*opts = append(*opts, authmethods.WithSamlAuthMethodApiUrlPrefix(c.flagApiUrlPrefix))
	}
	if c.flagIdpMetadata != "" {
		metadata, err := parseutil.ParsePath(c.flagIdpMetadata)
		if err != nil && !errors.Is(err, parseutil.ErrNotAUrl) {
			c.UI.Error(fmt.Sprintf("Error reading -%s: %s", idpMetadataFlagName, err))
			return false
		}
		*opts = append(*opts, authmethods.WithSamlAuthMethodIdpMetadata(metadata))
	}
	if c.flagGroupsAttribute != "" {
		*opts = append(*opts, authmethods.WithSamlAuthMethodGroupsAttribute(c.flagGroupsAttribute))
	}
	if c.Func == "change-state" && c.flagState == "" {
		c.UI.Error(fmt.Sprintf("-%s is required", stateFlagName))
		return false
	}
	return true
}

func executeExtraSamlActionsImpl(c *SamlCommand, origResp *api.Response, origItem *authmethods.AuthMethod, origError error, amClient *authmethods.Client, version uint32, opts []authmethods.Option) (*api.Response, *authmethods.AuthMethod, error) {
	if c.Func != "change-state" {
		return origResp, origItem, origError
	}
	result, err := amClient.ChangeState(c.Context, c.FlagId, version, c.flagState, opts...)
	if err != nil {
		return nil, nil, err
	}
	return result.GetResponse(), result.GetItem(), nil
}
