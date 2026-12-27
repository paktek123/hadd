// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package response

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const acs = "https://hadd.example.com/acs"

const good = `<?xml version="1.0"?><p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" Destination="https://hadd.example.com/acs" InResponseTo="_q">
<a:Issuer>idp</a:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
<a:Assertion ID="_a"><a:Issuer>idp</a:Issuer></a:Assertion></p:Response>`

func TestCheck(t *testing.T) {
	got, err := Check([]byte(good), acs)
	require.NoError(t, err)
	assert.Equal(t, "_q", got)

	sub := func(old, new string) string {
		require.Contains(t, good, old)
		return strings.Replace(good, old, new, 1)
	}
	for name, doc := range map[string]string{
		"empty":            "",
		"dtd":              `<!DOCTYPE x>` + strings.TrimPrefix(good, `<?xml version="1.0"?>`),
		"two roots":        good + "<x/>",
		"truncated":        good[:len(good)-4],
		"wrong root":       strings.ReplaceAll(good, "p:Response", "p:LogoutResponse"),
		"version":          sub(`Version="2.0"`, `Version="1.1"`),
		"destination":      sub(`Destination="https://hadd.example.com/acs"`, `Destination="https://evil.example.com"`),
		"unsolicited":      sub(`InResponseTo="_q"`, ``),
		"failed status":    sub("status:Success", "status:Requester"),
		"no status":        sub(`<p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>`, ""),
		"no assertion":     sub(`<a:Assertion ID="_a"><a:Issuer>idp</a:Issuer></a:Assertion>`, ""),
		"two assertions":   sub(`</p:Response>`, `<a:Assertion ID="_b"/></p:Response>`),
		"nested assertion": sub(`<a:Issuer>idp</a:Issuer></a:Assertion>`, `<a:Advice><a:Assertion ID="_b"/></a:Advice></a:Assertion>`),
		"other namespace":  sub(`<a:Assertion ID="_a">`, `<a:Assertion xmlns:a="urn:x" ID="_a">`),
		"encrypted":        sub(`</p:Response>`, `<a:EncryptedAssertion/></p:Response>`),
		"duplicate id":     sub(`ID="_a"`, `ID="_r"`),
		"duplicate Id":     sub(`<a:Issuer>idp</a:Issuer><p:Status>`, `<a:Issuer Id="_a">idp</a:Issuer><p:Status>`),
		"repeated attr":    sub(`Version="2.0"`, `Version="2.0" Destination="https://evil.example.com"`),
		"too deep":         sub(`<a:Issuer>idp</a:Issuer><p:Status>`, strings.Repeat("<x>", 40)+strings.Repeat("</x>", 40)+`<p:Status>`),
		"oversized":        good + strings.Repeat(" ", MaxLength),
	} {
		_, err := Check([]byte(doc), acs)
		assert.ErrorIs(t, err, ErrRefused, name)
	}
	_, err = Check([]byte(good), "")
	assert.ErrorIs(t, err, ErrRefused)
}
