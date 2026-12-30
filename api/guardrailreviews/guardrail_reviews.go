// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailreviews is the client of guardrail command reviews:
// commands that a guardrail rule holds back until another user approves them.
package guardrailreviews

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/paktek123/hadd/api"
)

// Review is a command that waits for a decision.
type Review struct {
	Id          string    `json:"id,omitempty"`
	ScopeId     string    `json:"scope_id,omitempty"`
	RuleId      string    `json:"rule_id,omitempty"`
	TargetId    string    `json:"target_id,omitempty"`
	RequesterId string    `json:"requester_id,omitempty"`
	ExpireTime  time.Time `json:"expire_time,omitempty"`
	// Command is only returned by Read. Treat it as a secret.
	Command string `json:"command,omitempty"`
	// CommandMasked means part of the command is hidden, so the review can
	// only be denied.
	CommandMasked bool `json:"command_masked,omitempty"`
}

// Result is one review, or the outcome of a decision, and the response it came
// from.
type Result struct {
	Item     *Review
	Response *api.Response
}

// ListResult is the pending reviews of one project and the response they came
// from.
type ListResult struct {
	Items    []*Review
	Response *api.Response
}

// Client is a client for guardrail command reviews.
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

func reviewPath(id string) string { return "guardrail-reviews/" + url.PathEscape(id) }

// List returns the pending reviews of a project, without their commands.
func (c *Client) List(ctx context.Context, scopeId string) (*ListResult, error) {
	if scopeId == "" {
		return nil, fmt.Errorf("empty scope_id value passed into List request")
	}
	var body struct {
		Items []*Review `json:"items"`
	}
	resp, err := c.send(ctx, "GET", "guardrail-reviews", nil, url.Values{"scope_id": {scopeId}}, &body)
	if err != nil {
		return nil, err
	}
	return &ListResult{Items: body.Items, Response: resp}, nil
}

// Read returns a pending review with its command.
func (c *Client) Read(ctx context.Context, id string) (*Result, error) {
	if id == "" {
		return nil, fmt.Errorf("empty id value passed into Read request")
	}
	item := new(Review)
	resp, err := c.send(ctx, "GET", reviewPath(id), nil, nil, item)
	if err != nil {
		return nil, err
	}
	return &Result{Item: item, Response: resp}, nil
}

// Approve approves a pending review, so that the requester may run the command
// once.
func (c *Client) Approve(ctx context.Context, id string) (*Result, error) {
	return c.decide(ctx, id, "approve")
}

// Deny denies a pending review.
func (c *Client) Deny(ctx context.Context, id string) (*Result, error) {
	return c.decide(ctx, id, "deny")
}

func (c *Client) decide(ctx context.Context, id, decision string) (*Result, error) {
	if id == "" {
		return nil, fmt.Errorf("empty id value passed into %s request", decision)
	}
	resp, err := c.send(ctx, "POST", reviewPath(id)+":"+decision, map[string]any{}, nil, &struct{}{})
	if err != nil {
		return nil, err
	}
	return &Result{Response: resp}, nil
}
