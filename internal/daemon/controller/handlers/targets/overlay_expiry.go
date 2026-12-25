// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"strings"
	"sync"
	"time"
)

type overlayWindowKey struct{}

// overlayWindow records, for one AuthorizeSession call, the overlay grants that
// were added and when each stops.
type overlayWindow struct {
	mu     sync.Mutex
	grants []overlayEnd
}

type overlayEnd struct {
	grant    string
	notAfter time.Time
}

func withOverlayWindow(ctx context.Context) (context.Context, *overlayWindow) {
	w := &overlayWindow{}
	return context.WithValue(ctx, overlayWindowKey{}, w), w
}

// recordOverlayEnd notes an overlay grant on the window in ctx, if any.
func recordOverlayEnd(ctx context.Context, grant string, notAfter time.Time) {
	w, _ := ctx.Value(overlayWindowKey{}).(*overlayWindow)
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.grants = append(w.grants, overlayEnd{grant: grant, notAfter: notAfter})
}

// capSeconds returns the session expiry, in Unix seconds, for targetId. When an
// overlay grant names the target (or all targets) the session ends no later
// than the last such approved request does. It applies even if the user also
// holds a standing grant: the shorter session is the safe choice.
func (w *overlayWindow) capSeconds(targetId string, expiry int64) int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var end time.Time
	for _, g := range w.grants {
		if mayCover(g.grant, targetId) && g.notAfter.After(end) {
			end = g.notAfter
		}
	}
	if !end.IsZero() && end.Unix() < expiry {
		return end.Unix()
	}
	return expiry
}

// mayCover reports whether grant can select targetId. Ids are matched exactly.
// A grant that names no ids counts as covering, since capping is the safe side.
func mayCover(grant, targetId string) bool {
	named := false
	for _, segment := range strings.Split(grant, ";") {
		key, value, _ := strings.Cut(segment, "=")
		if key != "id" && key != "ids" {
			continue
		}
		named = true
		for _, id := range strings.Split(value, ",") {
			if id == targetId || id == "*" {
				return true
			}
		}
	}
	return !named
}
