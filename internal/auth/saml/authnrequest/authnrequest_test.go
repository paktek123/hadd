// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authnrequest

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedirectURL(t *testing.T) {
	p := Params{Issuer: "https://hadd.example.com", ACSURL: "https://hadd.example.com/acs?a=1&b=<2>", Destination: "https://idp.example.com/sso?tenant=1&RelayState=old"}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got, id, err := RedirectURL(p, "state", now)
	require.NoError(t, err)
	u, err := url.Parse(got)
	require.NoError(t, err)
	assert.Equal(t, "idp.example.com", u.Host)
	assert.Equal(t, "1", u.Query().Get("tenant"))
	assert.Equal(t, []string{"state"}, u.Query()["RelayState"])
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	require.NoError(t, err)
	doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	require.NoError(t, err)
	for _, want := range []string{`ID="` + id + `"`, `Version="2.0"`, `IssueInstant="2026-01-02T03:04:05Z"`, `b=&lt;2&gt;`, `>https://hadd.example.com</Issuer>`} {
		assert.Contains(t, string(doc), want)
	}
	_, id2, err := RedirectURL(p, "", now)
	require.NoError(t, err)
	assert.NotEqual(t, id, id2)
}

func TestRedirectURL_Refuses(t *testing.T) {
	good := Params{Issuer: "sp", ACSURL: "https://a.example.com", Destination: "https://b.example.com"}
	for name, mod := range map[string]func(*Params){
		"no issuer":   func(p *Params) { p.Issuer = "" },
		"http dest":   func(p *Params) { p.Destination = "http://b.example.com" },
		"no dest":     func(p *Params) { p.Destination = "" },
		"userinfo":    func(p *Params) { p.Destination = "https://u@b.example.com" },
		"fragment":    func(p *Params) { p.Destination = "https://b.example.com/#f" },
		"http acs":    func(p *Params) { p.ACSURL = "http://a.example.com" },
		"missing acs": func(p *Params) { p.ACSURL = "" },
	} {
		p := good
		mod(&p)
		got, id, err := RedirectURL(p, "", time.Now())
		assert.Error(t, err, name)
		assert.Empty(t, got+id, name)
	}
	_, _, err := RedirectURL(good, strings.Repeat("r", 81), time.Now())
	assert.Error(t, err)
}
