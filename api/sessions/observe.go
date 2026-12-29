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
}

// ObserveResult is the result of Observe.
type ObserveResult struct {
	Item     *ObservationTicket
	Response *api.Response
}

// Observe asks to watch a live session of another user.
func (c *Client) Observe(ctx context.Context, sessionId string) (*ObserveResult, error) {
	if sessionId == "" {
		return nil, fmt.Errorf("empty sessionId value passed into Observe request")
	}
	if c.client == nil {
		return nil, errors.New("nil client")
	}
	req, err := c.client.NewRequest(ctx, "POST", fmt.Sprintf("sessions/%s:observe", sessionId), map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("error creating Observe request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error performing client request during Observe call: %w", err)
	}
	ret := &ObserveResult{Item: new(ObservationTicket), Response: resp}
	apiErr, err := resp.Decode(ret.Item)
	if err != nil {
		return nil, fmt.Errorf("error decoding Observe response: %w", err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	return ret, nil
}
