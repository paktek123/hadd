// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package approval binds a runbook approval to exactly what was reviewed: the
// runbook reference, the pinned commit SHA, the SHA-256 of the script bytes, the
// parameter names, a hash of the parameter values, the requester, the target and
// the session. Parameter values themselves are never stored in a binding or put
// in error text. The value hash belongs only in the approval record: it must
// never reach events, errors or logs, because values with little entropy can be
// recovered from it. The package performs no I/O and is not wired into any
// request path yet.
package approval

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/source"
)

// Errors returned by Bind and Verify. None of them contains a value.
var (
	ErrEmptyBinding = errors.New("approval: binding is empty or incomplete")
	ErrMismatch     = errors.New("approval: binding does not match the approved binding")
	// ErrDuplicateParam is returned for a duplicate parameter name.
	ErrDuplicateParam = errors.New("approval: duplicate parameter name")
)

// Binding is what an approval covers. Compare it only with Verify.
type Binding struct {
	RunbookRef string
	CommitSHA  string
	ScriptHash string
	// ParamNames is the sorted, duplicate-free set of parameter names.
	ParamNames []string
	// ParamHash is the SHA-256 of the validated parameter names and values.
	ParamHash string
	// RequesterID, TargetID and SessionID say who may run it, where, and in
	// which target session.
	RequesterID string
	TargetID    string
	SessionID   string
}

// Subject is what one run is for, apart from the script itself.
type Subject struct {
	RequesterID string
	TargetID    string
	SessionID   string
	// Params must come from the definition's Validate, so defaults are
	// included.
	Params runbook.Validated
}

// Bind builds the Binding for a definition fetched and pinned as pinned. It
// fails closed on an invalid pin, an empty runbook name, requester, target or
// session, an empty or duplicate parameter name, a value for a parameter the
// definition does not declare, or a script that does not match the pin.
func Bind(def runbook.Definition, pinned source.Pin, subject Subject) (Binding, error) {
	if def.Name == "" {
		return Binding{}, ErrEmptyBinding
	}
	if err := source.ValidateSHA(pinned.SHA); err != nil {
		return Binding{}, ErrEmptyBinding
	}
	if err := source.Verify(pinned, def.Script); err != nil {
		return Binding{}, ErrMismatch
	}
	names := make([]string, 0, len(def.Parameters))
	seen := make(map[string]struct{}, len(def.Parameters))
	for _, p := range def.Parameters {
		if p.Name == "" {
			return Binding{}, ErrEmptyBinding
		}
		if _, dup := seen[p.Name]; dup {
			return Binding{}, ErrDuplicateParam
		}
		seen[p.Name] = struct{}{}
		names = append(names, p.Name)
	}
	sort.Strings(names)
	for _, n := range subject.Params.Names() {
		if _, ok := seen[n]; !ok {
			return Binding{}, ErrMismatch
		}
	}
	b := Binding{
		RunbookRef: def.Name, CommitSHA: pinned.SHA, ScriptHash: pinned.ScriptSHA256, ParamNames: names,
		ParamHash:   hashParams(subject.Params),
		RequesterID: subject.RequesterID, TargetID: subject.TargetID, SessionID: subject.SessionID,
	}
	if !b.complete() {
		return Binding{}, ErrEmptyBinding
	}
	return b, nil
}

// hashParams hashes the validated values with length prefixes and sorted
// names, so no value can bleed into another.
func hashParams(v runbook.Validated) string {
	names := v.Names()
	sort.Strings(names)
	h := sha256.New()
	fmt.Fprintf(h, "runbook-params/v1\n%d\n", len(names))
	for _, n := range names {
		value, _ := v.Get(n)
		fmt.Fprintf(h, "%d:%s\n%d:%s\n", len(n), n, len(value), value)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (b Binding) complete() bool {
	if b.RunbookRef == "" || b.CommitSHA == "" || b.ScriptHash == "" ||
		b.ParamHash == "" || b.RequesterID == "" || b.TargetID == "" || b.SessionID == "" {
		return false
	}
	seen := make(map[string]struct{}, len(b.ParamNames))
	for _, n := range b.ParamNames {
		if n == "" {
			return false
		}
		if _, dup := seen[n]; dup {
			return false
		}
		seen[n] = struct{}{}
	}
	return true
}

// Canonical returns a deterministic encoding: length-prefixed fields with the
// parameter names sorted, so no field can bleed into another.
func (b Binding) Canonical() string {
	names := append([]string(nil), b.ParamNames...)
	sort.Strings(names)
	var sb strings.Builder
	sb.WriteString("runbook-approval-binding/v2\n")
	for _, f := range []string{b.RunbookRef, b.CommitSHA, b.ScriptHash, b.ParamHash, b.RequesterID, b.TargetID, b.SessionID} {
		fmt.Fprintf(&sb, "%d:%s\n", len(f), f)
	}
	fmt.Fprintf(&sb, "params:%d\n", len(names))
	for _, n := range names {
		fmt.Fprintf(&sb, "%d:%s\n", len(n), n)
	}
	return sb.String()
}

func eq(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Verify checks that current is exactly the approved binding. Any difference
// (runbook, SHA, script hash, added, removed or renamed parameter, a changed
// value, requester, target or session) or an empty
// binding on either side fails closed.
func Verify(approved, current Binding) error {
	if !approved.complete() || !current.complete() {
		return ErrEmptyBinding
	}
	// Compare canonical forms so unsorted input cannot match by accident.
	if !eq(approved.Canonical(), current.Canonical()) {
		return ErrMismatch
	}
	return nil
}

// GoString implements fmt.GoStringer and prints what String prints.
func (b Binding) GoString() string { return b.String() }

// Format implements fmt.Formatter so no verb can print the value hash.
func (b Binding) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(b.String())) }

// String implements fmt.Stringer. It never prints the value hash.
func (b Binding) String() string {
	return fmt.Sprintf("Binding{runbook=%q sha=%q params=%v}", b.RunbookRef, b.CommitSHA, b.ParamNames)
}
