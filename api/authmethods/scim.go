// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods

import (
	"context"
	"fmt"
	"time"

	"github.com/paktek123/hadd/api"
)

// ScimToken describes a SCIM bearer token. It never holds the token.
type ScimToken struct {
	Id             string    `json:"id,omitempty"`
	CreatedTime    time.Time `json:"created_time,omitempty"`
	ExpirationTime time.Time `json:"expiration_time,omitempty"`
	RevokedTime    time.Time `json:"revoked_time,omitempty"`
}

// ScimTokenCreateResult holds a new SCIM token. The token is only returned
// here.
type ScimTokenCreateResult struct {
	TokenId        string    `json:"token_id,omitempty"`
	Token          string    `json:"token,omitempty"`
	BaseUrl        string    `json:"base_url,omitempty"`
	ExpirationTime time.Time `json:"expiration_time,omitempty"`
	response       *api.Response
}

func (r *ScimTokenCreateResult) GetResponse() *api.Response { return r.response }

// ScimTokenListResult holds the SCIM tokens of an auth method.
type ScimTokenListResult struct {
	BaseUrl string       `json:"base_url,omitempty"`
	Tokens  []*ScimToken `json:"tokens,omitempty"`
	// RequireProvisionedUsers is whether only the users SCIM provisioned can
	// sign in with the auth method.
	RequireProvisionedUsers bool `json:"require_provisioned_users,omitempty"`
	response                *api.Response
}

func (r *ScimTokenListResult) GetResponse() *api.Response { return r.response }

// CreateScimToken creates a SCIM token for an OIDC or LDAP auth method. A zero
// lifetime leaves the default. The caller needs a grant that names
// create-scim-token.
func (c *Client) CreateScimToken(ctx context.Context, authMethodId string, lifetime time.Duration, opt ...Option) (*ScimTokenCreateResult, error) {
	body := map[string]any{}
	if lifetime != 0 {
		if lifetime < time.Second || lifetime > 365*24*time.Hour {
			return nil, fmt.Errorf("lifetime must be between a second and 365 days")
		}
		body["lifetime_seconds"] = uint32(lifetime / time.Second)
	}
	out := new(ScimTokenCreateResult)
	resp, err := c.scim(ctx, "POST", authMethodId, "create-scim-token", body, out, opt...)
	if err != nil {
		return nil, err
	}
	out.response = resp
	return out, nil
}

// ListScimTokens lists the SCIM tokens of an auth method. The caller needs a
// grant that names list-scim-tokens.
func (c *Client) ListScimTokens(ctx context.Context, authMethodId string, opt ...Option) (*ScimTokenListResult, error) {
	out := new(ScimTokenListResult)
	resp, err := c.scim(ctx, "GET", authMethodId, "list-scim-tokens", nil, out, opt...)
	if err != nil {
		return nil, err
	}
	out.response = resp
	return out, nil
}

// RevokeScimToken revokes a SCIM token at once. The caller needs a grant that
// names revoke-scim-token.
func (c *Client) RevokeScimToken(ctx context.Context, authMethodId, tokenId string, opt ...Option) error {
	if tokenId == "" {
		return fmt.Errorf("empty tokenId value passed into revoke-scim-token request")
	}
	_, err := c.scim(ctx, "POST", authMethodId, "revoke-scim-token", map[string]any{"token_id": tokenId}, &struct{}{}, opt...)
	return err
}

// UpdateScimSource sets whether only the users SCIM provisioned can sign in
// with an auth method. The caller needs a grant that names update-scim-source.
func (c *Client) UpdateScimSource(ctx context.Context, authMethodId string, requireProvisionedUsers bool, opt ...Option) error {
	_, err := c.scim(ctx, "POST", authMethodId, "update-scim-source", map[string]any{"require_provisioned_users": requireProvisionedUsers}, &struct{}{}, opt...)
	return err
}

func (c *Client) scim(ctx context.Context, method, authMethodId, verb string, body map[string]any, out any, opt ...Option) (*api.Response, error) {
	if authMethodId == "" {
		return nil, fmt.Errorf("empty authMethodId value passed into %s request", verb)
	}
	if c.client == nil {
		return nil, fmt.Errorf("nil client in %s request", verb)
	}
	_, apiOpts := getOpts(opt...)
	var reqBody any
	if body != nil {
		reqBody = body
	}
	req, err := c.client.NewRequest(ctx, method, fmt.Sprintf("auth-methods/%s:%s", authMethodId, verb), reqBody, apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error creating %s request: %w", verb, err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error performing client request during %s call: %w", verb, err)
	}
	apiErr, err := resp.Decode(out)
	if err != nil {
		return nil, fmt.Errorf("error decoding %s response: %w", verb, err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	return resp, nil
}
