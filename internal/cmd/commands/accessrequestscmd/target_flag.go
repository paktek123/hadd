// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/paktek123/hadd/api/targets"
)

const flagTarget = "target"

// targetIdForm is the text form of a target id.
var targetIdForm = regexp.MustCompile(`^(ttcp|tssh|trdp|tkube|thttp|tpg|tmy|tmg)_[A-Za-z0-9]{10}$`)

// errTargetNotResolved is the same for an unknown alias, an alias with no
// destination and a failed lookup, so it says nothing about which targets exist.
var errTargetNotResolved = errors.New("Unable to resolve -target to a target id. Check the alias and your permission to read the target.")

// targetGrants turns each -target value into a grant for authorize-session on
// one target id. An alias is resolved here, with the caller's own token, so the
// request and the server only ever hold ids.
func targetGrants(c *Command, values []string) ([]string, error) {
	var client *targets.Client
	grants := make([]string, 0, len(values))
	for _, v := range values {
		// A grant string or id list belongs in -grant; dot segments would
		// change the path of the lookup.
		if v == "" || v == "." || v == ".." || strings.ContainsAny(v, ";=,*/") {
			return nil, errors.New("-target takes one target id or target alias; use -grant for grant strings")
		}
		id := v
		if !targetIdForm.MatchString(v) {
			if client == nil {
				apiClient, err := c.Client()
				if err != nil {
					return nil, fmt.Errorf("Error creating API client: %w", err)
				}
				client = targets.NewClient(apiClient)
			}
			res, err := client.Read(c.Context, v)
			if err != nil || res == nil || res.GetItem() == nil {
				return nil, errTargetNotResolved
			}
			t := res.GetItem()
			if !targetIdForm.MatchString(t.Id) {
				return nil, errTargetNotResolved
			}
			id = t.Id
			c.UI.Warn(fmt.Sprintf("alias %s -> %s", stripControlChars(v), id))
		}
		grants = append(grants, "ids="+id+";type=target;actions=authorize-session")
	}
	return grants, nil
}
