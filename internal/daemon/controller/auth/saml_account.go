// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package auth

import "github.com/paktek123/hadd/internal/auth"

// samlAccount carries the claims of a SAML account into the request's user
// data. Only the claim getters are used.
type samlAccount struct {
	auth.Account
	subject, email string
}

func (a samlAccount) GetName() string      { return "" }
func (a samlAccount) GetLoginName() string { return "" }
func (a samlAccount) GetSubject() string   { return a.subject }
func (a samlAccount) GetEmail() string     { return a.email }
