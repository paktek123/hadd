// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubediscovery

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testToken = "test-token"

func fakeAPI(t *testing.T, h http.HandlerFunc) Config {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return Config{
		APIServer:     srv.URL,
		CA:            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		Token:         testToken,
		Resource:      Services,
		LabelSelector: "app=db",
		AllowCIDRs:    []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
}

func body(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) }
}

func TestList_services(t *testing.T) {
	var paths, queries []string
	cfg := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer "+testToken, r.Header.Get("Authorization"))
		paths = append(paths, r.URL.Path)
		queries = append(queries, r.URL.Query().Get("labelSelector")+"|"+r.URL.Query().Get("continue"))
		if r.URL.Query().Get("continue") == "" {
			_, _ = io.WriteString(w, `{"kind":"ServiceList","metadata":{"continue":"p2"},"items":[
				{"metadata":{"name":"web","namespace":"prod"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.2","clusterIPs":["10.0.0.2"]},
				 "status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.9"},{"hostname":"lb.example.com."}]}}},
				{"metadata":{"name":"headless","namespace":"prod"},"spec":{"type":"ClusterIP","clusterIP":"None","clusterIPs":["None"]}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"kind":"ServiceList","metadata":{},"items":[
			{"metadata":{"name":"ext","namespace":"prod"},"spec":{"type":"ExternalName","externalName":"db.example.com"}}]}`)
	})
	cfg.Namespace = "prod"

	got, err := List(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, []Host{
		{ID: "prod/ext", Namespace: "prod", Name: "ext", DNSNames: []string{"db.example.com"}},
		{ID: "prod/web", Namespace: "prod", Name: "web", IPAddresses: []string{"10.0.0.2", "203.0.113.9"}, DNSNames: []string{"lb.example.com"}},
	}, got)
	assert.Equal(t, []string{"/api/v1/namespaces/prod/services", "/api/v1/namespaces/prod/services"}, paths)
	assert.Equal(t, []string{"app=db|", "app=db|p2"}, queries)
}

func TestList_podsOnlyReady(t *testing.T) {
	pod := func(name, phase, ready, extra string) string {
		return `{"metadata":{"name":"` + name + `","namespace":"a"` + extra + `},"status":{"phase":"` + phase +
			`","podIP":"10.1.0.1","podIPs":[{"ip":"10.1.0.1"}],"conditions":[{"type":"Ready","status":"` + ready + `"}]}}`
	}
	cfg := fakeAPI(t, body(`{"kind":"PodList","items":[`+
		pod("ok", "Running", "True", "")+","+
		pod("unready", "Running", "False", "")+","+
		pod("pending", "Pending", "True", "")+","+
		pod("going", "Running", "True", `,"deletionTimestamp":"2026-01-01T00:00:00Z"`)+`]}`))
	cfg.Resource = Pods

	got, err := List(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, []Host{{ID: "a/ok", Namespace: "a", Name: "ok", IPAddresses: []string{"10.1.0.1"}}}, got)
}

func TestList_failsClosed(t *testing.T) {
	good := `{"kind":"ServiceList","items":[{"metadata":{"name":"a","namespace":"a"},"spec":{"clusterIP":"10.0.0.1"}}]`
	for name, h := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "server text")
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		},
		"not a list":  body(`{"kind":"Status"}`),
		"truncated":   body(good),
		"bad address": body(`{"kind":"ServiceList","items":[{"metadata":{"name":"a","namespace":"a"},"spec":{"clusterIP":"nope"}}]}`),
		"bad name":    body(`{"kind":"ServiceList","items":[{"metadata":{"name":"a\nb","namespace":"a"},"spec":{}}]}`),
		"endless":     body(`{"kind":"ServiceList","metadata":{"continue":"again"},"items":[]}`),
		"second page": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("continue") != "" {
				w.WriteHeader(http.StatusGone)
				return
			}
			_, _ = io.WriteString(w, good+`,"metadata":{"continue":"p2"}}`)
		},
		"oversized": body(`{"kind":"ServiceList","x":"` + string(make([]byte, maxPageBytes)) + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := List(context.Background(), fakeAPI(t, h))
			require.ErrorIs(t, err, ErrDiscovery)
			assert.Nil(t, got)
			assert.NotContains(t, err.Error(), testToken)
			assert.NotContains(t, err.Error(), "server text")
		})
	}
}

func TestList_refusesConfig(t *testing.T) {
	called := false
	base := fakeAPI(t, func(http.ResponseWriter, *http.Request) { called = true })
	other := fakeAPI(t, body(""))
	for name, change := range map[string]func(*Config){
		"plain http":      func(c *Config) { c.APIServer = "http://127.0.0.1:1" },
		"user info":       func(c *Config) { c.APIServer = "https://u@127.0.0.1:1" },
		"query":           func(c *Config) { c.APIServer += "?a=b" },
		"no CA":           func(c *Config) { c.CA = nil },
		"no token":        func(c *Config) { c.Token = "" },
		"token newline":   func(c *Config) { c.Token = "a\nb" },
		"resource":        func(c *Config) { c.Resource = "secrets" },
		"namespace":       func(c *Config) { c.Namespace = "../kube-system" },
		"no selector":     func(c *Config) { c.LabelSelector = "  " },
		"blocked address": func(c *Config) { c.AllowCIDRs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base
			change(&cfg)
			_, err := List(context.Background(), cfg)
			require.ErrorIs(t, err, ErrDiscovery)
			assert.False(t, called)
		})
	}
	// A CA that did not sign the server certificate is refused. httptest servers
	// share one certificate, so use an unrelated PEM block.
	cfg := other
	cfg.CA = []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	_, err := List(context.Background(), cfg)
	require.ErrorIs(t, err, ErrDiscovery)
}

// The object limit holds however the server pages.
func TestList_objectLimit(t *testing.T) {
	items := func(n int) string {
		return strings.TrimSuffix(strings.Repeat(`{"metadata":{"name":"a","namespace":"a"}},`, n), ",")
	}
	for name, h := range map[string]http.HandlerFunc{
		"one page over the limit": body(`{"kind":"ServiceList","items":[` + items(maxObjects+1) + `]}`),
		"over it across pages": func(w http.ResponseWriter, r *http.Request) {
			next := "p2"
			if r.URL.Query().Get("continue") != "" {
				next = ""
			}
			_, _ = io.WriteString(w, `{"kind":"ServiceList","metadata":{"continue":"`+next+`"},"items":[`+items(maxObjects/2+1)+`]}`)
		},
	} {
		got, err := List(context.Background(), fakeAPI(t, h))
		assert.ErrorIs(t, err, ErrDiscovery, name)
		assert.ErrorContains(t, err, "objects", name)
		assert.Empty(t, got, name)
	}

	_, err := List(context.Background(), fakeAPI(t, body(`{"kind":"ServiceList","items":[`+items(maxObjects)+`]}`)))
	assert.NoError(t, err)
}
