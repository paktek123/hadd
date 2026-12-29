// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailrules is the client of stored guardrail rules, which deny
// matching commands on ssh sessions with injected credentials.
package guardrailrules

import (
	"context"
	"fmt"
	"net/url"
	"strconv"

	"github.com/paktek123/hadd/api"
)

// Rule is a stored guardrail rule.
type Rule struct {
	Id          string   `json:"id,omitempty"`
	ScopeId     string   `json:"scope_id,omitempty"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	MatchKind   string   `json:"match_kind,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	Action      string   `json:"action,omitempty"`
	TargetIds   []string `json:"target_ids,omitempty"`
	Message     string   `json:"message,omitempty"`
	// Enabled is always sent, so that false disables the rule.
	Enabled bool   `json:"enabled"`
	Version uint32 `json:"version,omitempty"`
}

// Result is one rule and the response it came from.
type Result struct {
	Item     *Rule
	Response *api.Response
}

// ListResult is the rules of one scope and the response they came from.
type ListResult struct {
	Items    []*Rule
	Response *api.Response
}

// Client is a client for guardrail rules.
type Client struct{ client *api.Client }

// NewClient returns a client that uses a clone of c.
func NewClient(c *api.Client) *Client { return &Client{client: c.Clone()} }

func (c *Client) send(ctx context.Context, method, path string, body any, query url.Values, out any) (*api.Response, error) {
	if c.client == nil {
		return nil, fmt.Errorf("nil client")
	}
	req, err := c.client.NewRequest(ctx, method, path, body)
	if err != nil {
		return nil, fmt.Errorf("error creating request: %w", err)
	}
	if query != nil {
		req.URL.RawQuery = query.Encode()
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error performing request: %w", err)
	}
	apiErr, err := resp.Decode(out)
	if err != nil {
		return nil, fmt.Errorf("error decoding response: %w", err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	return resp, nil
}

func (c *Client) one(ctx context.Context, method, path string, body any) (*Result, error) {
	item := new(Rule)
	resp, err := c.send(ctx, method, path, body, nil, item)
	if err != nil {
		return nil, err
	}
	return &Result{Item: item, Response: resp}, nil
}

func rulePath(id string) string { return "guardrail-rules/" + url.PathEscape(id) }

// Create stores a rule in item.ScopeId.
func (c *Client) Create(ctx context.Context, item *Rule) (*Result, error) {
	if item == nil || item.ScopeId == "" {
		return nil, fmt.Errorf("a rule with a scope_id is required")
	}
	return c.one(ctx, "POST", "guardrail-rules", item)
}

// Read returns a rule.
func (c *Client) Read(ctx context.Context, id string) (*Result, error) {
	if id == "" {
		return nil, fmt.Errorf("empty id value passed into Read request")
	}
	return c.one(ctx, "GET", rulePath(id), nil)
}

// Update replaces rule id with item, whose Version must be the version the
// caller read.
func (c *Client) Update(ctx context.Context, id string, item *Rule) (*Result, error) {
	if id == "" || item == nil || item.Version == 0 {
		return nil, fmt.Errorf("an id and a rule with a version are required")
	}
	return c.one(ctx, "PATCH", rulePath(id), item)
}

// Delete removes rule id at the given version.
func (c *Client) Delete(ctx context.Context, id string, version uint32) (*Result, error) {
	if id == "" || version == 0 {
		return nil, fmt.Errorf("an id and a version are required")
	}
	q := url.Values{"version": {strconv.FormatUint(uint64(version), 10)}}
	resp, err := c.send(ctx, "DELETE", rulePath(id), nil, q, nil)
	if err != nil {
		return nil, err
	}
	return &Result{Response: resp}, nil
}

// List returns the rules owned by the scope.
func (c *Client) List(ctx context.Context, scopeId string) (*ListResult, error) {
	if scopeId == "" {
		return nil, fmt.Errorf("empty scope_id value passed into List request")
	}
	var body struct {
		Items []*Rule `json:"items"`
	}
	resp, err := c.send(ctx, "GET", "guardrail-rules", nil, url.Values{"scope_id": {scopeId}}, &body)
	if err != nil {
		return nil, err
	}
	return &ListResult{Items: body.Items, Response: resp}, nil
}
