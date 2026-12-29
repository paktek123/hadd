// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
)

// AnalyzerModel is the analyzer_model block: the model a worker asks for the
// risk level of a statement.
type AnalyzerModel struct {
	ApiKey  string `hcl:"api_key"`
	Model   string `hcl:"model"`
	BaseURL string `hcl:"base_url"`
}

// parseAnalyzerRules reads the analyzer_rules blocks. The rules themselves are
// validated when the controller loads them. Every key is checked, because HCL
// ignores what it does not know.
func parseAnalyzerRules(list *ast.ObjectList) ([]rulesource.AnalyzerStanza, error) {
	var out []rulesource.AnalyzerStanza
	seen := map[string]bool{}
	for i, item := range list.Filter("analyzer_rules").Items {
		n := i + 1
		var id string
		if len(item.Keys) == 1 {
			id, _ = item.Keys[0].Token.Value().(string)
		}
		if !ruleIdRegex.MatchString(id) || seen[id] {
			return nil, fmt.Errorf("analyzer_rules: block %d needs a unique label of letters, digits, '_', '.' or '-' (64 at most)", n)
		}
		seen[id] = true
		body, ok := item.Val.(*ast.ObjectType)
		if !ok {
			return nil, fmt.Errorf("analyzer_rules: block %d: expected a block", n)
		}
		if err := checkKeys(body.List, []string{"target_ids", "all_targets", "triggers", "all_statements", "low", "medium", "high"}); err != nil {
			return nil, fmt.Errorf("analyzer_rules: block %d: %w", n, err)
		}
		var decoded []rulesource.AnalyzerStanza
		if err := hcl.DecodeObject(&decoded, &ast.ObjectList{Items: []*ast.ObjectItem{item}}); err != nil || len(decoded) != 1 {
			return nil, fmt.Errorf("analyzer_rules: block %d has a value of the wrong type", n)
		}
		out = append(out, decoded[0])
	}
	return out, nil
}

// parseAnalyzerModel reads the analyzer_model block. api_key may be an env://
// or file:// reference. Errors never carry a value.
func parseAnalyzerModel(list *ast.ObjectList) (*AnalyzerModel, error) {
	items := list.Filter("analyzer_model").Items
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) > 1 || len(items[0].Keys) != 0 {
		return nil, errors.New("analyzer_model: expected one block without a label")
	}
	body, ok := items[0].Val.(*ast.ObjectType)
	if !ok {
		return nil, errors.New("analyzer_model: expected a block")
	}
	if err := checkKeys(body.List, []string{"api_key", "model", "base_url"}); err != nil {
		return nil, fmt.Errorf("analyzer_model: %w", err)
	}
	out := &AnalyzerModel{}
	if err := hcl.DecodeObject(out, items[0].Val); err != nil {
		return nil, errors.New("analyzer_model: a value has the wrong type")
	}
	key, err := parseutil.ParsePath(out.ApiKey)
	if err != nil && !errors.Is(err, parseutil.ErrNotAUrl) {
		return nil, errors.New("analyzer_model: api_key could not be read")
	}
	if out.ApiKey = strings.TrimSpace(key); out.ApiKey == "" {
		return nil, errors.New("analyzer_model: api_key is required")
	}
	return out, nil
}
