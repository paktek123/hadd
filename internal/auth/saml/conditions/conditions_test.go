// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package conditions

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCheck(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	good := func() (Assertion, Expected) {
		return Assertion{
				Issuer: "idp", ConfirmationMethod: bearer, AudienceRestrictions: [][]string{{"other", "sp"}}, Recipient: "acs", InResponseTo: "_1",
				NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(5 * time.Minute),
			},
			Expected{Issuer: "idp", Audience: "sp", Recipient: "acs", InResponseTo: "_1"}
	}
	a, w := good()
	assert.NoError(t, Check(a, w, now))
	a.NotBefore = time.Time{}
	assert.NoError(t, Check(a, w, now))

	for name, c := range map[string]struct {
		mod  func(*Assertion, *Expected)
		want error
	}{
		"holder of key":   {func(a *Assertion, _ *Expected) { a.ConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key" }, ErrConfirmation},
		"no confirmation": {func(a *Assertion, _ *Expected) { a.ConfirmationMethod = "" }, ErrConfirmation},
		"issuer":          {func(a *Assertion, _ *Expected) { a.Issuer = "evil" }, ErrIssuer},
		"empty issuer":    {func(a *Assertion, w *Expected) { a.Issuer, w.Issuer = "", "" }, ErrIssuer},
		"no audience":     {func(a *Assertion, _ *Expected) { a.AudienceRestrictions = nil }, ErrAudience},
		"second excludes": {func(a *Assertion, _ *Expected) { a.AudienceRestrictions = [][]string{{"sp"}, {"x"}} }, ErrAudience},
		"empty audience":  {func(a *Assertion, w *Expected) { a.AudienceRestrictions, w.Audience = [][]string{{""}}, "" }, ErrAudience},
		"recipient":       {func(a *Assertion, _ *Expected) { a.Recipient = "x" }, ErrRecipient},
		"unsolicited":     {func(a *Assertion, w *Expected) { a.InResponseTo, w.InResponseTo = "", "" }, ErrInResponseTo},
		"other request":   {func(a *Assertion, _ *Expected) { a.InResponseTo = "_2" }, ErrInResponseTo},
		"no expiry":       {func(a *Assertion, _ *Expected) { a.NotOnOrAfter = time.Time{} }, ErrTime},
		"expired":         {func(a *Assertion, _ *Expected) { a.NotOnOrAfter = now.Add(-Skew) }, ErrTime},
		"too long":        {func(a *Assertion, _ *Expected) { a.NotOnOrAfter = now.Add(2 * time.Hour) }, ErrTime},
		"not yet valid":   {func(a *Assertion, _ *Expected) { a.NotBefore = now.Add(2 * Skew) }, ErrTime},
	} {
		a, w := good()
		c.mod(&a, &w)
		assert.ErrorIs(t, Check(a, w, now), c.want, name)
	}
}
