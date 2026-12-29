// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionmask"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	canary = "AKIAIOSFODNN7EXAMPLE"
	get    = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
)

func maskingSets(t *testing.T) *services.SessionRuleSets {
	t.Helper()
	rules := []masking.Rule{{
		ID: "aws", Detector: masking.KindAWSAccessKey, Enabled: true,
		AppliesTo: masking.Selectors{AllTargets: true},
	}}
	b, err := masking.EncodeRules(rules)
	require.NoError(t, err)
	return &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: b,
		SetHash: masking.HashRules(rules), RuleIds: []string{"aws"},
	}}}
}

func masked(t *testing.T, em masking.Emitter) func(*Config) {
	t.Helper()
	sessionmask.InstallEmitter(em)
	t.Cleanup(func() { sessionmask.InstallEmitter(nil) })
	m, err := sessionmask.FromRuleSets(context.Background(), maskingSets(t), "thttp_1", "u_1")
	require.NoError(t, err)
	return func(c *Config) { c.Masking = m }
}

func tlsApp(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	app := httptest.NewTLSServer(h)
	t.Cleanup(app.Close)
	return app
}

func TestMaskingOfResponses(t *testing.T) {
	seen := make(chan http.Header, 1)
	app := tlsApp(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		w.Header().Set("Etag", `"abc"`)
		w.Header().Set("Trailer", "X-Extra")
		_, _ = io.WriteString(w, "key: "+canary[:7])
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, canary[7:]+" end")
		w.Header().Set("X-Extra", canary)
	})
	em := &masking.RecordingEmitter{}
	s := start(t, app, &audit{}, masked(t, em))

	got, body := s.do(t, "GET / HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nAccept-Encoding: gzip\r\n\r\n")
	assert.Equal(t, http.StatusOK, got.StatusCode)
	assert.Equal(t, "key: [REDACTED:aws_access_key] end", body)
	assert.Empty(t, got.Header.Get("Etag"))
	assert.Empty(t, got.Header.Get("Content-Length"))
	h := <-seen
	assert.Empty(t, h.Get("Range"))
	assert.Equal(t, "identity", h.Get("Accept-Encoding"))

	s.cancel()
	require.NoError(t, s.wait(t))
	events := em.Events()
	require.Len(t, events, 1)
	assert.Equal(t, 1, events[0].Count)
	assert.Equal(t, "u_1", events[0].PrincipalId)
}

// A response that can not be scanned as it is sent is refused.
func TestMaskingRefusesResponses(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"compressed": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, canary)
		},
		"partial": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Range", "bytes 0-9/20")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, canary[:10])
		},
		"utf-16": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=UTF-16LE")
			_, _ = io.WriteString(w, canary)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, tlsApp(t, h), &audit{}, masked(t, &masking.RecordingEmitter{}))
			got, body := s.do(t, get)
			assert.Equal(t, http.StatusBadGateway, got.StatusCode)
			assert.Empty(t, body)
		})
	}
}

// A failure in the middle of a body breaks the connection and delivers none of
// what was held.
func TestMaskingFailureDeliversNothingHeld(t *testing.T) {
	for name, tt := range map[string]struct {
		body string
		em   masking.Emitter
	}{
		"byte order mark": {"\xff\xfe" + canary, &masking.RecordingEmitter{}},
		"audit":           {"key " + canary, &masking.RecordingEmitter{Err: errors.New("down")}},
	} {
		t.Run(name, func(t *testing.T) {
			app := tlsApp(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tt.body) })
			s := start(t, app, &audit{}, masked(t, tt.em))
			_, err := io.WriteString(s.client, get)
			require.NoError(t, err)
			all, _ := io.ReadAll(s.br)
			assert.NotContains(t, string(all), canary[:8])
			assert.NotContains(t, string(all), "\r\n0\r\n\r\n")
		})
	}
}

func TestScannableType(t *testing.T) {
	for _, v := range []string{"", "text/html", "application/json; charset=UTF-8", `text/plain; charset="iso-8859-1"`, "text/html;charset=windows-1252;"} {
		assert.True(t, scannableType(v), v)
	}
	for _, v := range []string{
		"text/plain; charset=utf-16", "text/plain; charset=ucs-2", "text/plain; charset=unicode",
		"text/plain; charset=csUnicode", "text/plain; charset=unicodeFEFF", "text/plain; charset=iso-10646-ucs-2",
		"text/plain; charset=utf-32be", "text/plain; charset=iso-2022-jp", "text/plain; charset=",
		"text/plain; charset=utf-8; charset=unicode", "text/plain; charset=unicode; charset*=utf-8''utf-8",
		"text/plain, text/html; charset=unicode",
	} {
		assert.False(t, scannableType(v), v)
	}
}

// A rule the worker can not decide on refuses the session, and is not left out.
func TestMaskingRefusesUndecidableSelectors(t *testing.T) {
	sessionmask.InstallEmitter(&masking.RecordingEmitter{})
	t.Cleanup(func() { sessionmask.InstallEmitter(nil) })
	rules := []masking.Rule{
		{ID: "aws", Detector: masking.KindAWSAccessKey, Enabled: true, AppliesTo: masking.Selectors{AllTargets: true}},
		{ID: "jwt", Detector: masking.KindJWT, Enabled: true, AppliesTo: masking.Selectors{ScopeIDs: []string{"p_1"}}},
	}
	b, err := masking.EncodeRules(rules)
	require.NoError(t, err)
	_, err = sessionmask.FromRuleSets(context.Background(), &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: b,
		SetHash: masking.HashRules(rules), RuleIds: []string{"aws", "jwt"},
	}}}, "thttp_1", "u_1")
	require.Error(t, err)
}

func TestMaskingRefusesRequests(t *testing.T) {
	app := tlsApp(t, func(http.ResponseWriter, *http.Request) { t.Error("the application was reached") })
	for name, tt := range map[string]struct {
		raw    string
		status int
	}{
		"upgrade":  {"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", http.StatusBadRequest},
		"http 1.0": {"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n", http.StatusHTTPVersionNotSupported},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t, app, &audit{}, masked(t, &masking.RecordingEmitter{}))
			got, _ := s.do(t, tt.raw)
			assert.Equal(t, tt.status, got.StatusCode)
		})
	}
}

func TestMaskingFromRuleSetsRefuses(t *testing.T) {
	ctx := context.Background()
	sessionmask.InstallEmitter(&masking.RecordingEmitter{})
	t.Cleanup(func() { sessionmask.InstallEmitter(nil) })
	refused := func(sets *services.SessionRuleSets, principal string) {
		t.Helper()
		m, err := sessionmask.FromRuleSets(ctx, sets, "thttp_1", principal)
		require.Error(t, err)
		assert.Nil(t, m)
		assert.False(t, strings.Contains(err.Error(), "aws"))
	}

	guard := maskingSets(t)
	guard.RuleSets = append(guard.RuleSets, &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_GUARDRAILS})
	refused(guard, "u_1")
	tampered := maskingSets(t)
	tampered.RuleSets[0].SetHash = strings.Repeat("0", 64)
	refused(tampered, "u_1")
	refused(maskingSets(t), "")
	sessionmask.InstallEmitter(nil)
	refused(maskingSets(t), "u_1")
}
