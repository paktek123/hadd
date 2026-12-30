// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package bsr

import (
	"slices"
	"strings"
)

// ConnectionIds returns the ids of the connections listed in the session's
// metadata, sorted.
func (s *Session) ConnectionIds() []string {
	if s == nil || s.Meta == nil {
		return nil
	}
	return containerIds(s.Meta.connections, connectionFileNameTemplate)
}

// ChannelIds returns the ids of the channels listed in the connection's
// metadata, sorted.
func (c *Connection) ChannelIds() []string {
	if c == nil || c.Meta == nil {
		return nil
	}
	return containerIds(c.Meta.channels, channelFileNameTemplate)
}

// containerIds returns the ids in names, which are file names made with
// template.
func containerIds(names map[string]bool, template string) []string {
	_, suffix, _ := strings.Cut(template, "%s")
	ids := make([]string, 0, len(names))
	for name := range names {
		if id, ok := strings.CutSuffix(name, suffix); ok && id != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}
