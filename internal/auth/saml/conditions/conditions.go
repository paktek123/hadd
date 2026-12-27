// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package conditions checks the validity conditions of a SAML assertion. It is
// an additional gate, never a substitute for signature verification: the
// caller must only pass values read from an assertion whose XML signature was
// verified. No SAML auth method exists yet.
package conditions

import (
	"errors"
	"slices"
	"time"
)

const (
	// Skew is the clock difference tolerated between the IdP and us.
	Skew = time.Minute
	// maxLifetime bounds how far ahead an assertion may claim to be valid.
	maxLifetime = time.Hour
)

// bearer is the only subject confirmation method accepted.
const bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

// Errors returned by Check, in the order the conditions are checked.
var (
	ErrIssuer       = errors.New("saml: assertion issuer does not match")
	ErrAudience     = errors.New("saml: assertion is not for this service provider")
	ErrRecipient    = errors.New("saml: assertion recipient does not match")
	ErrInResponseTo = errors.New("saml: assertion does not answer our request")
	ErrTime         = errors.New("saml: assertion is not valid at this time")
	ErrConfirmation = errors.New("saml: assertion subject is not confirmed by bearer")
)

// Assertion holds the values read from a verified assertion.
type Assertion struct {
	Issuer string
	// ConfirmationMethod is the Method of the SubjectConfirmation whose data
	// gives Recipient, InResponseTo and NotOnOrAfter.
	ConfirmationMethod string
	// AudienceRestrictions has one entry per AudienceRestriction element.
	AudienceRestrictions [][]string
	Recipient            string
	InResponseTo         string
	NotBefore            time.Time // optional
	NotOnOrAfter         time.Time // required
}

// Expected holds what this service provider requires.
type Expected struct {
	Issuer       string
	Audience     string
	Recipient    string
	InResponseTo string // the id of the request we sent; IdP initiated login is refused
}

// Check returns nil only when every condition holds. An empty expectation
// never matches.
func Check(a Assertion, want Expected, now time.Time) error {
	if want.Issuer == "" || a.Issuer != want.Issuer {
		return ErrIssuer
	}
	if a.ConfirmationMethod != bearer {
		return ErrConfirmation
	}
	// Every restriction must name us (SAML core 2.5.1.4), and there must be one.
	if want.Audience == "" || len(a.AudienceRestrictions) == 0 {
		return ErrAudience
	}
	for _, r := range a.AudienceRestrictions {
		if !slices.Contains(r, want.Audience) {
			return ErrAudience
		}
	}
	if want.Recipient == "" || a.Recipient != want.Recipient {
		return ErrRecipient
	}
	if want.InResponseTo == "" || a.InResponseTo != want.InResponseTo {
		return ErrInResponseTo
	}
	if a.NotOnOrAfter.IsZero() || !now.Add(-Skew).Before(a.NotOnOrAfter) || a.NotOnOrAfter.Sub(now) > maxLifetime+Skew {
		return ErrTime
	}
	if !a.NotBefore.IsZero() && now.Add(Skew).Before(a.NotBefore) {
		return ErrTime
	}
	return nil
}
