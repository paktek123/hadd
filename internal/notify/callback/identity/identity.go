// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package identity maps a chat user to a hadd user for approval callbacks
// (docs/rfc/notifications.md). The mapping comes only from entries an
// administrator wrote; nothing a chat service sends, such as an email address or
// a display name, takes part. An unknown user maps to nobody.
//
// It is a library: no configuration accepts these entries yet and nothing
// outside tests imports it.
package identity

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/paktek123/hadd/globals"
)

// Provider is a chat service.
type Provider string

// Providers.
const (
	Slack Provider = "slack"
	Teams Provider = "teams"
)

// MaxEntries bounds one mapping.
const MaxEntries = 1000

// Errors. They name an entry by its position, never by its content.
var (
	ErrInvalid = errors.New("identity: invalid chat user mapping")
	ErrUnknown = errors.New("identity: chat user is not mapped")
)

// Entry maps one chat user in one workspace (Slack) or tenant (Teams) to one
// hadd user.
type Entry struct {
	Provider  Provider
	Workspace string
	ChatUser  string
	UserID    string
}

var (
	slackID = regexp.MustCompile(`^[A-Z0-9]{2,32}$`)
	guid    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	userID  = regexp.MustCompile(`^u_[A-Za-z0-9]{4,32}$`)
)

// reservedUsers are the ids of the anonymous, any-authenticated and recovery
// users. None is a person, so none may be mapped.
var reservedUsers = map[string]bool{
	globals.AnonymousUserId:        true,
	globals.AnyAuthenticatedUserId: true,
	globals.RecoveryUserId:         true,
}

type key struct {
	provider  Provider
	workspace string
	id        string
}

// Map is an immutable mapping. A nil or zero Map knows nobody.
type Map struct {
	users map[key]string
}

// normalize checks the ids a provider uses. Entra ids are GUIDs, which compare
// without regard to case; Slack ids are case sensitive.
func normalize(p Provider, id string) (string, bool) {
	switch p {
	case Slack:
		return id, slackID.MatchString(id)
	case Teams:
		id = strings.ToLower(id)
		return id, guid.MatchString(id)
	}
	return "", false
}

// New builds a Map. It refuses the whole set on any invalid entry, or when a
// chat user or a hadd user appears twice in one workspace.
func New(entries []Entry) (*Map, error) {
	if len(entries) > MaxEntries {
		return nil, fmt.Errorf("%w: more than %d entries", ErrInvalid, MaxEntries)
	}
	users := make(map[key]string, len(entries))
	mapped := make(map[key]bool, len(entries))
	for i, e := range entries {
		ws, wsOK := normalize(e.Provider, e.Workspace)
		id, idOK := normalize(e.Provider, e.ChatUser)
		if !wsOK || !idOK || !userID.MatchString(e.UserID) || reservedUsers[e.UserID] {
			return nil, fmt.Errorf("%w: entry %d", ErrInvalid, i)
		}
		chat, user := key{e.Provider, ws, id}, key{e.Provider, ws, e.UserID}
		if _, dup := users[chat]; dup || mapped[user] {
			return nil, fmt.Errorf("%w: entry %d repeats a user", ErrInvalid, i)
		}
		users[chat], mapped[user] = e.UserID, true
	}
	return &Map{users: users}, nil
}

// Lookup returns the hadd user mapped to a chat user, or ErrUnknown.
func (m *Map) Lookup(p Provider, workspace, chatUser string) (string, error) {
	if m == nil {
		return "", ErrUnknown
	}
	ws, wsOK := normalize(p, workspace)
	id, idOK := normalize(p, chatUser)
	if !wsOK || !idOK {
		return "", ErrUnknown
	}
	u, ok := m.users[key{p, ws, id}]
	if !ok {
		return "", ErrUnknown
	}
	return u, nil
}
