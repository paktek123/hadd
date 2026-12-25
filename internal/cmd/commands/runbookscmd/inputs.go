// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/paktek123/hadd/api/runbooks"
)

// writeInputs adds the parameters and target selector of a runbook to its
// table, so a reader sees what it takes and where it applies. It writes
// nothing for a runbook that has neither.
func writeInputs(b *strings.Builder, item *runbooks.Runbook) {
	if len(item.Parameters) > 0 {
		b.WriteString("\n  Parameters:\n")
		for _, p := range item.Parameters {
			if p == nil {
				continue
			}
			parts := []string{shown(p.Type)}
			if p.Required {
				parts = append(parts, "required")
			}
			if p.HasDefault {
				parts = append(parts, "default "+strconv.Quote(p.Default))
			}
			if len(p.AllowedValues) > 0 {
				values := make([]string, len(p.AllowedValues))
				for i, v := range p.AllowedValues {
					values[i] = strconv.Quote(v)
				}
				parts = append(parts, "one of "+strings.Join(values, " "))
			}
			if p.Regex != "" {
				parts = append(parts, "matching "+strconv.Quote(p.Regex))
			}
			if p.Type == "int" {
				parts = append(parts, fmt.Sprintf("%d to %d", p.Min, p.Max))
			}
			fmt.Fprintf(b, "    %s: %s\n", shown(p.Name), strings.Join(parts, ", "))
		}
	}
	if !hasSelector(item.Selector) {
		return
	}
	b.WriteString("\n  Target Selector:\n")
	if item.Selector.AllTargets {
		b.WriteString("    All targets\n")
	}
	for _, l := range []struct {
		label string
		ids   []string
	}{{"Target IDs", item.Selector.TargetIds}, {"Scope IDs", item.Selector.ScopeIds}} {
		if len(l.ids) == 0 {
			continue
		}
		ids := make([]string, len(l.ids))
		for i, id := range l.ids {
			ids[i] = shown(id)
		}
		fmt.Fprintf(b, "    %s: %s\n", l.label, strings.Join(ids, ", "))
	}
}

// shown quotes stored text that holds anything unprintable, so it cannot
// rewrite the rest of the output.
func shown(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return strconv.Quote(s)
	}
	return s
}
