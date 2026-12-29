// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/paktek123/hadd/internal/notify/sender"
)

// ChatCallback is one `chat_callback "<name>"` block: it lets approvers decide
// access requests from a chat service (docs/rfc/notifications.md).
type ChatCallback struct {
	Name     string
	Provider identity.Provider
	// Notifier names the notifier block whose messages these approvers read.
	Notifier string
	// SecretRef is an env:// or file:// reference, never the secret.
	SecretRef string
	// Users is the only source of who a chat user is.
	Users []identity.Entry
}

// String, GoString and Format never print the reference or the mapping.
func (ChatCallback) String() string   { return "config.ChatCallback{redacted}" }
func (ChatCallback) GoString() string { return "config.ChatCallback{redacted}" }
func (c ChatCallback) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, c.String())
}

var (
	chatCallbackName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	chatEnvName      = regexp.MustCompile(`^env://[A-Za-z_][A-Za-z0-9_]{0,127}$`)

	chatCallbackKeys = []string{"provider", "notifier", "secret", "user"}
	chatUserKeys     = []string{"workspace", "chat_user", "user_id"}
)

// onlyKeys reports whether obj has no key outside allowed, and no key other
// than repeatable twice.
func onlyKeys(obj *ast.ObjectType, allowed []string, repeatable string) bool {
	seen := map[string]bool{}
	for _, kv := range obj.List.Items {
		if len(kv.Keys) != 1 {
			return false
		}
		k := fmt.Sprint(kv.Keys[0].Token.Value())
		if !slices.Contains(allowed, k) || (seen[k] && k != repeatable) {
			return false
		}
		seen[k] = true
	}
	return true
}

// parseChatCallbacks parses the chat_callback blocks against the parsed
// notifiers. Errors name a block, never a secret reference or a user.
func parseChatCallbacks(root *ast.ObjectList, notifiers []sender.Destination) ([]ChatCallback, error) {
	var out []ChatCallback
	names, used := map[string]bool{}, map[string]bool{}
	for _, item := range root.Filter("chat_callback").Items {
		if len(item.Keys) != 1 {
			return nil, fmt.Errorf(`"chat_callback" blocks need exactly one label: chat_callback "<name>" { ... }`)
		}
		name := fmt.Sprint(item.Keys[0].Token.Value())
		if !chatCallbackName.MatchString(name) || names[name] {
			return nil, fmt.Errorf("chat_callback: the name must be unique and match %s", chatCallbackName)
		}
		names[name] = true
		fail := func(why string) ([]ChatCallback, error) {
			return nil, fmt.Errorf("chat_callback %q: %s", name, why)
		}
		obj, ok := item.Val.(*ast.ObjectType)
		if !ok || !onlyKeys(obj, chatCallbackKeys, "user") {
			return fail("unknown, repeated or unsupported key")
		}
		c := ChatCallback{Name: name}
		provider, _ := stringKey(obj, "provider")
		// The notifier that carries these approvers' messages must be of the
		// provider's type.
		var notifierType string
		switch identity.Provider(provider) {
		case identity.Teams:
			c.Provider, notifierType = identity.Teams, sender.TypeTeams
		case identity.Slack:
			c.Provider, notifierType = identity.Slack, sender.TypeSlack
		default:
			return fail(`provider must be "slack" or "teams"`)
		}

		c.SecretRef, _ = stringKey(obj, "secret")
		path, isFile := strings.CutPrefix(c.SecretRef, "file://")
		if !chatEnvName.MatchString(c.SecretRef) && (!isFile || !filepath.IsAbs(path)) {
			return fail("secret must be an env:// or absolute file:// reference")
		}

		c.Notifier, _ = stringKey(obj, "notifier")
		i := slices.IndexFunc(notifiers, func(d sender.Destination) bool { return d.Name == c.Notifier })
		switch {
		case i < 0 || notifiers[i].Type != notifierType:
			return fail(fmt.Sprintf("notifier must name a notifier of type %q", notifierType))
		case len(notifiers[i].Kinds) > 0 && !slices.Contains(notifiers[i].Kinds, string(notify.KindRequested)):
			return fail(`the notifier must receive "requested" events`)
		case used[c.Notifier]:
			return fail("the notifier already has a chat_callback")
		}
		used[c.Notifier] = true

		for _, u := range obj.List.Filter("user").Items {
			uo, ok := u.Val.(*ast.ObjectType)
			if !ok || len(u.Keys) != 0 || !onlyKeys(uo, chatUserKeys, "") {
				return fail("a user block takes only workspace, chat_user and user_id")
			}
			var raw struct {
				Workspace string `hcl:"workspace"`
				ChatUser  string `hcl:"chat_user"`
				UserID    string `hcl:"user_id"`
			}
			if err := hcl.DecodeObject(&raw, u.Val); err != nil {
				return fail("invalid user block")
			}
			c.Users = append(c.Users, identity.Entry{Provider: c.Provider, Workspace: raw.Workspace, ChatUser: raw.ChatUser, UserID: raw.UserID})
		}
		if len(c.Users) == 0 {
			return fail("at least one user block is required")
		}
		if _, err := identity.New(c.Users); err != nil {
			return fail("invalid user mapping: " + err.Error())
		}
		out = append(out, c)
	}
	return out, nil
}
