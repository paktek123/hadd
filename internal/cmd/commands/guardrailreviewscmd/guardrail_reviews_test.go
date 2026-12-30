// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrailreviewscmd

import (
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/guardrailreviews"
)

func TestItemTableCannotBeRewritten(t *testing.T) {
	got := itemTable(&guardrailreviews.Review{
		Id:      "grrv_1",
		RuleId:  "rule\n  Requester ID: u_fake",
		Command: "ls\n  Requester ID:  u_fake\r\x1b[2J\u202e",
	})
	for _, bad := range []string{"\r", "\x1b", "\u202e", "\n  Requester ID:"} {
		if strings.Contains(got, bad) {
			t.Errorf("output holds %q: %q", bad, got)
		}
	}
	if !strings.Contains(got, "\n    | ls\n    |   Requester ID:") {
		t.Errorf("command lines are not marked: %q", got)
	}
	if strings.Contains(got, "can only be denied") {
		t.Error("an unmasked command is marked masked")
	}
	if !strings.Contains(itemTable(&guardrailreviews.Review{CommandMasked: true}), "can only be denied") {
		t.Error("a masked command is not marked")
	}
}
