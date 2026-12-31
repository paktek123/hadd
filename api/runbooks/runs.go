// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/paktek123/hadd/api"
)

// A run is one execution of a verified runbook over the requester's own ssh
// session, after another user has read and approved it. These methods are
// hand-written; the generator does not produce them.

// RunSummary is a run as List returns it, without its parameter values.
type RunSummary struct {
	Id          string `json:"id,omitempty"`
	RunbookId   string `json:"runbook_id,omitempty"`
	RequesterId string `json:"requester_id,omitempty"`
	SessionId   string `json:"session_id,omitempty"`
	TargetId    string `json:"target_id,omitempty"`
	// Status is pending, approved, denied, used or expired.
	Status         string    `json:"status,omitempty"`
	CreatedTime    time.Time `json:"created_time,omitempty"`
	ExpirationTime time.Time `json:"expiration_time,omitempty"`
}

// RunParameter is a parameter value of a run. Treat the values as secrets.
type RunParameter struct {
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
	// DefaultValue is the definition's default, set when HasDefault is true.
	DefaultValue string `json:"default_value,omitempty"`
	HasDefault   bool   `json:"has_default,omitempty"`
}

// Run is what an approver reads before deciding.
type Run struct {
	Id           string          `json:"id,omitempty"`
	RunbookId    string          `json:"runbook_id,omitempty"`
	Name         string          `json:"name,omitempty"`
	RequesterId  string          `json:"requester_id,omitempty"`
	SessionId    string          `json:"session_id,omitempty"`
	TargetId     string          `json:"target_id,omitempty"`
	Repository   string          `json:"repository,omitempty"`
	CommitSha    string          `json:"commit_sha,omitempty"`
	ScriptPath   string          `json:"script_path,omitempty"`
	ScriptSha256 string          `json:"script_sha256,omitempty"`
	Parameters   []*RunParameter `json:"parameters,omitempty"`
}

// RequestRunResult is the id of a new run.
type RequestRunResult struct {
	RunId    string
	Response *api.Response
}

// RunListResult is the runs of one project.
type RunListResult struct {
	Items    []*RunSummary
	Response *api.Response
}

// RunResult is one run, or the outcome of a decision.
type RunResult struct {
	Item     *Run
	Response *api.Response
}

func (c *Client) sendRun(ctx context.Context, method, path string, body any, query url.Values, out any) (*api.Response, error) {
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

func runPath(id string) string { return "runbooks/runs/" + url.PathEscape(id) }

// RequestRun asks for a run of runbook id over the caller's session. A zero
// ttl leaves the lifetime of the request to the server.
func (c *Client) RequestRun(ctx context.Context, id, sessionId string, parameters map[string]string, ttl time.Duration) (*RequestRunResult, error) {
	switch {
	case id == "":
		return nil, fmt.Errorf("empty id value passed into RequestRun request")
	case sessionId == "":
		return nil, fmt.Errorf("empty session_id value passed into RequestRun request")
	case ttl != 0 && (ttl < time.Second || ttl > 7*24*time.Hour):
		return nil, fmt.Errorf("ttl must be between one second and seven days")
	}
	body := map[string]any{"session_id": sessionId}
	if len(parameters) > 0 {
		body["parameters"] = parameters
	}
	if ttl != 0 {
		body["ttl_seconds"] = uint32(ttl / time.Second)
	}
	var out struct {
		RunId string `json:"run_id"`
	}
	resp, err := c.sendRun(ctx, "POST", "runbooks/"+url.PathEscape(id)+":execute", body, nil, &out)
	if err != nil {
		return nil, err
	}
	return &RequestRunResult{RunId: out.RunId, Response: resp}, nil
}

// ListRuns returns the runs of a project, without their parameter values.
func (c *Client) ListRuns(ctx context.Context, scopeId string) (*RunListResult, error) {
	if scopeId == "" {
		return nil, fmt.Errorf("empty scope_id value passed into ListRuns request")
	}
	var body struct {
		Items []*RunSummary `json:"items"`
	}
	resp, err := c.sendRun(ctx, "GET", "runbooks/runs", nil, url.Values{"scope_id": {scopeId}}, &body)
	if err != nil {
		return nil, err
	}
	return &RunListResult{Items: body.Items, Response: resp}, nil
}

// ReadRun returns a run with its parameter values. The server shows them once
// to each user, and only a user who has read them can approve the run.
func (c *Client) ReadRun(ctx context.Context, runId string) (*RunResult, error) {
	if runId == "" {
		return nil, fmt.Errorf("empty id value passed into ReadRun request")
	}
	item := new(Run)
	resp, err := c.sendRun(ctx, "POST", runPath(runId)+":read", map[string]any{}, nil, item)
	if err != nil {
		return nil, err
	}
	return &RunResult{Item: item, Response: resp}, nil
}

// DecideRun approves or refuses a run.
func (c *Client) DecideRun(ctx context.Context, runId string, approve bool) (*RunResult, error) {
	if runId == "" {
		return nil, fmt.Errorf("empty id value passed into DecideRun request")
	}
	resp, err := c.sendRun(ctx, "POST", runPath(runId)+":approve", map[string]any{"approve": approve}, nil, &struct{}{})
	if err != nil {
		return nil, err
	}
	return &RunResult{Response: resp}, nil
}
