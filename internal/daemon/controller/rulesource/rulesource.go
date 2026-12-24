// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package rulesource holds the controller's in-memory, immutable snapshot of
// compiled session rule sets (masking and guardrails). It is the controller
// half of #410. LookupSession reads a Holder when one is installed, but no
// configuration feeds one yet (enforcement-first), so no session receives a
// rule set from here.
//
// Rules come from static controller configuration only, never from a request.
// Events and errors carry kinds and fixed reasons, never rule sources.
package rulesource

import (
	"errors"
	"maps"
	"sync"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// Errors. They never carry rule sources or compiled bytes.
var (
	// ErrNoSnapshot is returned when no snapshot is loaded or it has no set
	// for the requested kind. A caller that requires the set must refuse.
	ErrNoSnapshot = errors.New("rulesource: no rule set snapshot loaded")
	// ErrReloadRefused is returned when a reload failed. The previous snapshot
	// is kept.
	ErrReloadRefused = errors.New("rulesource: reload refused, previous snapshot kept")
	// ErrNoCompiler is returned by NewHolder when no compiler is given.
	ErrNoCompiler = errors.New("rulesource: no compiler")
)

// Compiler compiles one source for kind. It returns the compiled bytes and
// the hash the worker will verify. It must fail for an empty or invalid source.
type Compiler func(kind services.SessionRuleSet_Kind, source []byte) (compiled []byte, hash string, err error)

// Set is one compiled rule set with its hash. Callers get copies.
type Set struct {
	Kind     services.SessionRuleSet_Kind
	Compiled []byte
	Hash     string
}

// snapshot is immutable once published.
type snapshot struct {
	sets     map[services.SessionRuleSet_Kind]Set
	required map[services.SessionRuleSet_Kind]RequiredFor
}

// Holder keeps the last good snapshot. It is safe for concurrent use.
type Holder struct {
	// reloadMu serializes reloads, so the published snapshot always matches
	// the last accepted audit event.
	reloadMu sync.Mutex
	mu       sync.RWMutex
	cur      *snapshot
	compile  Compiler
}

// NewHolder returns an empty holder that compiles with compile.
func NewHolder(compile Compiler) (*Holder, error) {
	if compile == nil {
		return nil, ErrNoCompiler
	}
	return &Holder{compile: compile}, nil
}

// Reload compiles every source and, only when all of them compile, replaces the
// current snapshot. Any failure keeps the previous snapshot and returns
// ErrReloadRefused. The returned error never includes a source.
func (h *Holder) Reload(sources map[services.SessionRuleSet_Kind][]byte, opts ...ReloadOption) error {
	h.reloadMu.Lock()
	defer h.reloadMu.Unlock()
	next, err := h.build(sources, opts...)
	if err != nil {
		return err
	}
	h.publish(next)
	return nil
}

// build compiles sources into a snapshot without publishing it.
func (h *Holder) build(sources map[services.SessionRuleSet_Kind][]byte, opts ...ReloadOption) (*snapshot, error) {
	// An empty reload would drop every previously loaded kind, so refuse it
	// and keep the last good snapshot.
	if len(sources) == 0 {
		return nil, ErrReloadRefused
	}
	next := &snapshot{sets: make(map[services.SessionRuleSet_Kind]Set, len(sources))}
	for kind, src := range sources {
		if len(src) == 0 {
			return nil, ErrReloadRefused
		}
		compiled, hash, err := h.compile(kind, src)
		if err != nil || len(compiled) == 0 || hash == "" {
			return nil, ErrReloadRefused
		}
		next.sets[kind] = Set{
			Kind:     kind,
			Compiled: append([]byte(nil), compiled...),
			Hash:     hash,
		}
	}
	// Selectors carry forward from the published snapshot, so that a reload
	// that names none cannot silently stop requiring a rule set. A selector is
	// removed only by passing WithRequiredFor with an empty RequiredFor.
	if cur := h.current(); cur != nil && len(cur.required) > 0 {
		next.required = maps.Clone(cur.required)
	}
	for _, opt := range opts {
		if err := opt(next); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func (h *Holder) publish(next *snapshot) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cur = next
}

// Get returns a copy of the set for kind. It returns ErrNoSnapshot when no
// snapshot is loaded or the kind is absent.
func (h *Holder) Get(kind services.SessionRuleSet_Kind) (Set, error) {
	return h.current().get(kind)
}

func (h *Holder) current() *snapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.cur
}

func (cur *snapshot) get(kind services.SessionRuleSet_Kind) (Set, error) {
	if cur == nil {
		return Set{}, ErrNoSnapshot
	}
	s, ok := cur.sets[kind]
	if !ok {
		return Set{}, ErrNoSnapshot
	}
	s.Compiled = append([]byte(nil), s.Compiled...)
	return s, nil
}
