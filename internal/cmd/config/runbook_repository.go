// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/netip"
	"regexp"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/source/gitfetch"
)

// RunbookRepository is one `runbook_repository "<name>"` block: a Git
// repository that runbook scripts may be verified from (docs/runbooks.md).
type RunbookRepository struct {
	Name string
	// URL is an https URL with no user, query or fragment.
	URL string
	// Ref is the branch or tag whose history a script's commit must be in.
	Ref string
	// Scopes are the only scopes whose runbooks may name the repository.
	Scopes []string
	// Username and PasswordRef are optional and go together. PasswordRef is an
	// env:// or file:// reference, never the password.
	Username    string
	PasswordRef string
	// AllowCIDRs permits addresses the guarded dialer blocks by default.
	AllowCIDRs []netip.Prefix
}

var (
	runbookRepositoryKeys  = []string{"url", "ref", "scopes", "username", "password", "allow_cidrs"}
	runbookRepositoryScope = regexp.MustCompile(`^(global|[op]_[A-Za-z0-9]{10})$`)
)

// parseRunbookRepositories parses the runbook_repository blocks. Errors name a
// block, never its address or credential.
func parseRunbookRepositories(root *ast.ObjectList) ([]RunbookRepository, error) {
	var out []RunbookRepository
	names := map[string]bool{}
	for _, item := range root.Filter("runbook_repository").Items {
		if len(item.Keys) != 1 {
			return nil, fmt.Errorf(`"runbook_repository" blocks need exactly one label: runbook_repository "<name>" { ... }`)
		}
		name := fmt.Sprint(item.Keys[0].Token.Value())
		if !runbook.ValidRepositoryId(name) || names[name] {
			return nil, fmt.Errorf("runbook_repository: the name must be unique, lowercase letters, digits, _ or -, at most 64 characters")
		}
		names[name] = true
		fail := func(why string) ([]RunbookRepository, error) {
			return nil, fmt.Errorf("runbook_repository %q: %s", name, why)
		}
		obj, ok := item.Val.(*ast.ObjectType)
		if !ok || !onlyKeys(obj, runbookRepositoryKeys, "") {
			return fail("unknown, repeated or unsupported key")
		}
		var raw struct {
			URL        string   `hcl:"url"`
			Ref        string   `hcl:"ref"`
			Scopes     []string `hcl:"scopes"`
			Username   string   `hcl:"username"`
			Password   string   `hcl:"password"`
			AllowCIDRs []string `hcl:"allow_cidrs"`
		}
		if err := hcl.DecodeObject(&raw, item.Val); err != nil {
			return fail("invalid block")
		}
		r := RunbookRepository{Name: name, URL: raw.URL, Ref: raw.Ref, Scopes: raw.Scopes, Username: raw.Username, PasswordRef: raw.Password}
		if len(r.Scopes) == 0 {
			return fail("scopes must list at least one scope id")
		}
		for _, s := range r.Scopes {
			if !runbookRepositoryScope.MatchString(s) {
				return fail("scopes must be global, o_ or p_ scope ids")
			}
		}
		for _, c := range raw.AllowCIDRs {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return fail("allow_cidrs must hold CIDR prefixes")
			}
			r.AllowCIDRs = append(r.AllowCIDRs, p)
		}
		if _, err := gitfetch.New(map[string]gitfetch.Repository{name: {URL: r.URL, Ref: r.Ref, Username: r.Username, PasswordRef: r.PasswordRef}}); err != nil {
			return fail("url must be https with no user, query or fragment; ref must be set to a refs/heads/ or refs/tags/ name; username and an env:// or file:// password go together")
		}
		out = append(out, r)
	}
	return out, nil
}
