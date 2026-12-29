// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accounts

import (
	"context"
	"fmt"
)

// MfaEnrolment is the secret of a second factor that is not yet active.
type MfaEnrolment struct {
	Secret string `json:"secret,omitempty"`
	Url    string `json:"url,omitempty"`
}

// StartMfaEnrolment starts enrolling a second factor for the caller's own
// password account.
func (c *Client) StartMfaEnrolment(ctx context.Context, accountId, password string, opt ...Option) (*MfaEnrolment, error) {
	out := new(MfaEnrolment)
	if err := c.mfa(ctx, accountId, "start-mfa-enrolment", map[string]any{"password": password}, out, opt...); err != nil {
		return nil, err
	}
	return out, nil
}

// ConfirmMfaEnrolment activates the second factor with a first code and returns
// the recovery codes.
func (c *Client) ConfirmMfaEnrolment(ctx context.Context, accountId, password, code string, opt ...Option) ([]string, error) {
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := c.mfa(ctx, accountId, "confirm-mfa-enrolment", map[string]any{"password": password, "code": code}, &out, opt...); err != nil {
		return nil, err
	}
	return out.RecoveryCodes, nil
}

// RemoveMfa removes the second factor. Set exactly one of code and
// recoveryCode.
func (c *Client) RemoveMfa(ctx context.Context, accountId, password, code, recoveryCode string, opt ...Option) error {
	body := map[string]any{"password": password}
	if code != "" {
		body["code"] = code
	}
	if recoveryCode != "" {
		body["recovery_code"] = recoveryCode
	}
	return c.mfa(ctx, accountId, "remove-mfa", body, &struct{}{}, opt...)
}

// ResetMfa removes the second factor of another user's password account. The
// caller needs a grant that names reset-mfa.
func (c *Client) ResetMfa(ctx context.Context, accountId string, opt ...Option) error {
	return c.mfa(ctx, accountId, "reset-mfa", map[string]any{}, &struct{}{}, opt...)
}

func (c *Client) mfa(ctx context.Context, accountId, verb string, body map[string]any, out any, opt ...Option) error {
	if accountId == "" {
		return fmt.Errorf("empty accountId value passed into %s request", verb)
	}
	if c.client == nil {
		return fmt.Errorf("nil client in %s request", verb)
	}
	_, apiOpts := getOpts(opt...)
	req, err := c.client.NewRequest(ctx, "POST", fmt.Sprintf("accounts/%s:%s", accountId, verb), body, apiOpts...)
	if err != nil {
		return fmt.Errorf("error creating %s request: %w", verb, err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("error performing client request during %s call: %w", verb, err)
	}
	apiErr, err := resp.Decode(out)
	if err != nil {
		return fmt.Errorf("error decoding %s response: %w", verb, err)
	}
	if apiErr != nil {
		return apiErr
	}
	return nil
}
