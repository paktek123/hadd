// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The numbers are the published example IBANs.
func TestIBANDetector(t *testing.T) {
	found := func(in string) []string {
		var out []string
		for _, s := range IBANDetector().Find([]byte(in)) {
			out = append(out, in[s.Start:s.End])
		}
		return out
	}
	for _, iban := range []string{
		"GB82WEST12345698765432", "DE89370400440532013000",
		"GB82 WEST 1234 5698 7654 32", "DE89 3704 0044 0532 0130 00",
	} {
		assert.Equal(t, []string{iban}, found("pay "+iban+" today"), iban)
		assert.Equal(t, []string{iban}, found(iban+" EUR"), iban)
	}
	// An IBAN after another one, or after something that looks like the start
	// of one, is still found.
	two := []string{"BE68 5390 0754 7034", "DE89 3704 0044 0532 0130 00"}
	assert.Equal(t, two, found(two[0]+" "+two[1]))
	assert.Equal(t, two[1:], found("AB12 "+two[1]))
	for _, in := range []string{
		"GB82WEST12345698765433", "gb82west12345698765432", "XGB82WEST12345698765432",
		"GB82 WEST 1234", "AB12CDEFGHIJKLMNOP",
	} {
		assert.Empty(t, found(in), in)
	}
}
