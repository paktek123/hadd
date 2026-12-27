// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package approval_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/approval"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/stretchr/testify/require"
)

const (
	sha1 = "0123456789abcdef0123456789abcdef01234567"
	sha2 = "fedcba9876543210fedcba9876543210fedcba98"
)

func def(script string, names ...string) runbook.Definition {
	d := runbook.Definition{Name: "restart-svc", Interpreter: runbook.InterpreterPosixSh, Script: []byte(script)}
	for _, n := range names {
		d.Parameters = append(d.Parameters, runbook.Parameter{Name: n, Type: runbook.TypeString, Regex: "[A-Za-z0-9_.-]+"})
	}
	return d
}

// subject is a complete run subject whose values are what d's defaults and the
// given values validate to.
func subject(t *testing.T, d runbook.Definition, values map[string]string) approval.Subject {
	t.Helper()
	d.Script = []byte("true")
	c, err := runbook.Compile(d)
	require.NoError(t, err)
	v, err := c.Validate(values)
	require.NoError(t, err)
	return approval.Subject{RequesterID: "u_1", TargetID: "ttcp_1", SessionID: "s_1", Params: v}
}

func bind(t *testing.T, sha string, d runbook.Definition) approval.Binding {
	t.Helper()
	pin, err := source.NewPin(sha, d.Script)
	require.NoError(t, err)
	s := approval.Subject{RequesterID: "u_1", TargetID: "ttcp_1", SessionID: "s_1"}
	b, err := approval.Bind(d, pin, s)
	require.NoError(t, err)
	return b
}

func TestVerify(t *testing.T) {
	base := bind(t, sha1, def("echo hi", "b", "a"))
	tests := []struct {
		name string
		cur  approval.Binding
		want error
	}{
		{"same", bind(t, sha1, def("echo hi", "a", "b")), nil},
		{"different sha", bind(t, sha2, def("echo hi", "a", "b")), approval.ErrMismatch},
		{"different script", bind(t, sha1, def("echo bye", "a", "b")), approval.ErrMismatch},
		{"param added", bind(t, sha1, def("echo hi", "a", "b", "c")), approval.ErrMismatch},
		{"param removed", bind(t, sha1, def("echo hi", "a")), approval.ErrMismatch},
		{"param renamed", bind(t, sha1, def("echo hi", "a", "z")), approval.ErrMismatch},
		{"different runbook", func() approval.Binding { b := base; b.RunbookRef = "other"; return b }(), approval.ErrMismatch},
		{"zero current", approval.Binding{}, approval.ErrEmptyBinding},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := approval.Verify(base, tc.cur)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
	require.ErrorIs(t, approval.Verify(approval.Binding{}, base), approval.ErrEmptyBinding)
	require.ErrorIs(t, approval.Verify(approval.Binding{}, approval.Binding{}), approval.ErrEmptyBinding)
}

func TestVerifyUnsortedNamesDoNotBypass(t *testing.T) {
	base := bind(t, sha1, def("x", "a", "b"))
	cur := base
	cur.ParamNames = []string{"b", "a"} // same set, different order: still the same set
	require.NoError(t, approval.Verify(base, cur))
	cur.ParamNames = []string{"a", "a"}
	require.Error(t, approval.Verify(base, cur))
}

func TestVerifyRejectsDuplicateNamesOnBothSides(t *testing.T) {
	d := bind(t, sha1, def("x", "a", "b"))
	d.ParamNames = []string{"a", "a"}
	require.ErrorIs(t, approval.Verify(d, d), approval.ErrEmptyBinding)
}

func TestBindFailsClosed(t *testing.T) {
	d := def("x", "a")
	pin, err := source.NewPin(sha1, d.Script)
	require.NoError(t, err)
	sub := approval.Subject{RequesterID: "u_1", TargetID: "ttcp_1", SessionID: "s_1"}
	_, err = approval.Bind(d, pin, approval.Subject{TargetID: "ttcp_1", SessionID: "s_1"})
	require.ErrorIs(t, err, approval.ErrEmptyBinding)
	_, err = approval.Bind(d, pin, approval.Subject{RequesterID: "u_1", SessionID: "s_1"})
	require.ErrorIs(t, err, approval.ErrEmptyBinding)
	_, err = approval.Bind(d, pin, approval.Subject{RequesterID: "u_1", TargetID: "ttcp_1"})
	require.ErrorIs(t, err, approval.ErrEmptyBinding)
	_, err = approval.Bind(runbook.Definition{Script: d.Script}, pin, sub)
	require.ErrorIs(t, err, approval.ErrEmptyBinding)
	_, err = approval.Bind(d, source.Pin{}, sub)
	require.ErrorIs(t, err, approval.ErrEmptyBinding)
	_, err = approval.Bind(def("tampered", "a"), pin, sub)
	require.ErrorIs(t, err, approval.ErrMismatch)
	_, err = approval.Bind(def("x", "a", "a"), pin, sub)
	require.ErrorIs(t, err, approval.ErrDuplicateParam)
	_, err = approval.Bind(def("x", ""), pin, sub)
	require.ErrorIs(t, err, approval.ErrEmptyBinding)
}

func TestCanonicalGolden(t *testing.T) {
	b := bind(t, sha1, def("echo hi", "zeta", "alpha"))
	want := "runbook-approval-binding/v2\n" +
		"11:restart-svc\n" +
		"40:" + sha1 + "\n" +
		"64:" + b.ScriptHash + "\n" +
		"64:" + b.ParamHash + "\n" +
		"3:u_1\n" +
		"6:ttcp_1\n" +
		"3:s_1\n" +
		"params:2\n" +
		"5:alpha\n" +
		"4:zeta\n"
	require.Equal(t, want, b.Canonical())
	// Deterministic.
	require.Equal(t, b.Canonical(), bind(t, sha1, def("echo hi", "alpha", "zeta")).Canonical())
}

func TestValuesNeverAppear(t *testing.T) {
	const canary = "CANARY-VALUE-9f8e7d"
	d := def("echo hi", "p")
	d.Parameters[0].Default = canary
	d.Parameters[0].HasDefault = true
	b := bind(t, sha1, d)
	out := []string{b.Canonical(), b.String(), fmt.Sprintf("%v %+v %#v", b, b, b)}
	cur := bind(t, sha2, d)
	err := approval.Verify(b, cur)
	require.Error(t, err)
	out = append(out, err.Error())
	for _, o := range out {
		require.False(t, strings.Contains(o, canary), "value leaked: %s", o)
	}
}

func TestVerifyBindsValuesRequesterTargetAndSession(t *testing.T) {
	const canary = "CANARY-VALUE-5a1c"
	d := def("echo hi", "P", "Q")
	pin, err := source.NewPin(sha1, d.Script)
	require.NoError(t, err)
	base := subject(t, d, map[string]string{"P": canary, "Q": "1"})
	approved, err := approval.Bind(d, pin, base)
	require.NoError(t, err)

	tests := map[string]func(*approval.Subject){
		"value":     func(s *approval.Subject) { s.Params = subject(t, d, map[string]string{"P": canary, "Q": "2"}).Params },
		"moved":     func(s *approval.Subject) { s.Params = subject(t, d, map[string]string{"P": "1", "Q": canary}).Params },
		"omitted":   func(s *approval.Subject) { s.Params = subject(t, d, map[string]string{"P": canary}).Params },
		"requester": func(s *approval.Subject) { s.RequesterID = "u_2" },
		"target":    func(s *approval.Subject) { s.TargetID = "ttcp_2" },
		"session":   func(s *approval.Subject) { s.SessionID = "s_2" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			s := base
			change(&s)
			current, err := approval.Bind(d, pin, s)
			require.NoError(t, err)
			err = approval.Verify(approved, current)
			require.ErrorIs(t, err, approval.ErrMismatch)
			require.NotContains(t, err.Error(), canary)
		})
	}
	printed := fmt.Sprintf("%v %+v %#v %s", approved, approved, approved, approved.String())
	require.NotContains(t, printed, canary)
	require.NotContains(t, printed, approved.ParamHash)

	_, err = approval.Bind(def("echo hi", "P"), pin, base)
	require.ErrorIs(t, err, approval.ErrMismatch)
}
