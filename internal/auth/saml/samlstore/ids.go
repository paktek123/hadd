// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlstore

import (
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth"
	"github.com/paktek123/hadd/internal/types/resource"
)

// Subtype is the subtype of SAML auth methods, accounts and managed groups.
const Subtype = globals.Subtype("saml")

func init() {
	globals.RegisterPrefixToResourceInfo(globals.SamlAuthMethodPrefix, resource.AuthMethod, auth.Domain, Subtype)
	globals.RegisterPrefixToResourceInfo(globals.SamlAccountPrefix, resource.Account, auth.Domain, Subtype)
	globals.RegisterPrefixToResourceInfo(globals.SamlManagedGroupPrefix, resource.ManagedGroup, auth.Domain, Subtype)
}
