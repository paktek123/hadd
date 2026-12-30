// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/recording/maskingrecord"
)

// SetMaskingRecordWriter installs the database the masking of sessions is
// recorded in. It is called once, before the service is registered.
func (ws *workerServiceServer) SetMaskingRecordWriter(w db.Writer) {
	ws.maskingRecordWriter = w
}

// recordSessionMasking records the hash of the masking set in sets, which are
// about to be given to a worker for sessionId, or that there is none. The
// caller must not give them out if it fails.
func (ws *workerServiceServer) recordSessionMasking(ctx context.Context, sessionId string, sets *services.SessionRuleSets) error {
	if ws.maskingRecordWriter == nil {
		return nil
	}
	return maskingrecord.Delivered(ctx, ws.maskingRecordWriter, sessionId, maskingSetHash(sets))
}

// maskingSetHash returns the hash of the masking set in sets, or "" for none.
func maskingSetHash(sets *services.SessionRuleSets) string {
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() == services.SessionRuleSet_KIND_MASKING {
			return s.GetSetHash()
		}
	}
	return ""
}
