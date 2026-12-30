// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

// SetRequireModerator sets whether sessions of the target need an attached
// moderator.
func (t *Target) SetRequireModerator(required bool) {
	t.RequireModerator = required
}
