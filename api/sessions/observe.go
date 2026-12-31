// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessions

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/paktek123/hadd/api"
)

// ObservationTicket is what a client needs to watch a session on the worker
// that serves it.
type ObservationTicket struct {
	SessionId        string `json:"session_id,omitempty"`
	ObservationToken string `json:"observation_token,omitempty"`
	// Certificate is the DER certificate the worker presents for the session.
	Certificate     []byte    `json:"certificate,omitempty"`
	WorkerAddresses []string  `json:"worker_addresses,omitempty"`
	ExpirationTime  time.Time `json:"expiration_time,omitempty"`
	// WebAddresses are where a web browser can watch. Only Observe sets it.
	WebAddresses []string `json:"web_addresses,omitempty"`
}

// ObserveResult is the result of Observe and Moderate.
type ObserveResult struct {
	Item     *ObservationTicket
	Response *api.Response
}

// Observe asks to watch a live session of another user.
func (c *Client) Observe(ctx context.Context, sessionId string) (*ObserveResult, error) {
	return c.ticket(ctx, sessionId, "observe", "Observe")
}

// Moderate asks to watch a live session of another user as its moderator.
func (c *Client) Moderate(ctx context.Context, sessionId string) (*ObserveResult, error) {
	return c.ticket(ctx, sessionId, "moderate", "Moderate")
}

func (c *Client) ticket(ctx context.Context, sessionId, action, call string) (*ObserveResult, error) {
	if sessionId == "" {
		return nil, fmt.Errorf("empty sessionId value passed into %s request", call)
	}
	if c.client == nil {
		return nil, errors.New("nil client")
	}
	req, err := c.client.NewRequest(ctx, "POST", fmt.Sprintf("sessions/%s:%s", sessionId, action), map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("error creating %s request: %w", call, err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error performing client request during %s call: %w", call, err)
	}
	ret := &ObserveResult{Item: new(ObservationTicket), Response: resp}
	apiErr, err := resp.Decode(ret.Item)
	if err != nil {
		return nil, fmt.Errorf("error decoding %s response: %w", call, err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	return ret, nil
}
