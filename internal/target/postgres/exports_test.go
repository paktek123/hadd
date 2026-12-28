// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package postgres

import "github.com/paktek123/hadd/internal/target/postgres/store"

// NewStoreForTest returns the store of a target to be updated.
func NewStoreForTest(publicId, projectId string) *store.Target {
	return &store.Target{PublicId: publicId, ProjectId: projectId}
}

// HooksForTest returns the hooks registered for the subtype.
func HooksForTest() targetHooks { return targetHooks{} }
