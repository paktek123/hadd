// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlstore

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"strings"

	"github.com/paktek123/hadd/internal/auth"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/types/resource"
)

var _ auth.AuthMethod = (*AuthMethod)(nil)

func init() {
	auth.RegisterAuthMethodSubtype(Subtype, authMethodHooks{})
}

// The methods of auth.AuthMethod.

func (m *AuthMethod) GetPublicId() string                 { return m.PublicId }
func (m *AuthMethod) GetScopeId() string                  { return m.ScopeId }
func (m *AuthMethod) GetName() string                     { return m.Name }
func (m *AuthMethod) GetDescription() string              { return m.Description }
func (m *AuthMethod) GetCreateTime() *timestamp.Timestamp { return m.CreateTime }
func (m *AuthMethod) GetUpdateTime() *timestamp.Timestamp { return m.UpdateTime }
func (m *AuthMethod) GetVersion() uint32                  { return m.Version }
func (m *AuthMethod) GetIsPrimaryAuthMethod() bool        { return m.IsPrimaryAuthMethod }
func (m *AuthMethod) GetResourceType() resource.Type      { return resource.AuthMethod }

// authMethodHooks builds a method from a row of the listing of all auth methods.
type authMethodHooks struct{}

// NewAuthMethod implements auth.AuthMethodSubtypeHooks.
func (authMethodHooks) NewAuthMethod(ctx context.Context, result *auth.AuthMethodListQueryResult) (auth.AuthMethod, error) {
	const op = "samlstore.(authMethodHooks).NewAuthMethod"
	m := &AuthMethod{
		PublicId:            result.PublicId,
		ScopeId:             result.ScopeId,
		IsPrimaryAuthMethod: result.IsPrimaryAuthMethod,
		Name:                result.Name,
		Description:         result.Description,
		CreateTime:          result.CreateTime,
		UpdateTime:          result.UpdateTime,
		Version:             result.Version,
		State:               result.State,
		Active:              result.State != StateInactive,
		Issuer:              result.Issuer,
		SSOURL:              result.Urls,
		APIURL:              result.ApiUrl,
		GroupsAttribute:     result.GroupsAttribute,
	}
	for _, encoded := range strings.Split(result.Certs, "|") {
		if encoded == "" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errors.New(ctx, errors.Decode, op, "a stored certificate cannot be decoded")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New(ctx, errors.Decode, op, "a stored certificate cannot be parsed")
		}
		m.Certificates = append(m.Certificates, cert)
	}
	return m, nil
}
