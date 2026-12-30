// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrailreviews

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/paktek123/hadd/api"
)

func TestRequests(t *testing.T) {
	ctx := context.Background()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	apiClient, err := api.NewClient(&api.Config{Addr: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(apiClient)

	for _, f := range []func() error{
		func() error { _, err := c.List(ctx, "p_1"); return err },
		func() error { _, err := c.Read(ctx, "grrv_1"); return err },
		func() error { _, err := c.Approve(ctx, "grrv_1"); return err },
		// An id cannot reach another path.
		func() error { _, err := c.Deny(ctx, "a/b"); return err },
	} {
		if err := f(); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"GET /v1/guardrail-reviews?scope_id=p_1",
		"GET /v1/guardrail-reviews/grrv_1",
		"POST /v1/guardrail-reviews/grrv_1:approve",
		"POST /v1/guardrail-reviews/a%252Fb:deny",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d: got %q, want %q", i, got[i], want[i])
		}
	}

	// An empty id sends nothing.
	for _, f := range []func() error{
		func() error { _, err := c.List(ctx, ""); return err },
		func() error { _, err := c.Read(ctx, ""); return err },
		func() error { _, err := c.Approve(ctx, ""); return err },
		func() error { _, err := c.Deny(ctx, ""); return err },
	} {
		if f() == nil {
			t.Error("an empty id was accepted")
		}
	}
	if len(got) != len(want) {
		t.Errorf("an empty id sent a request: %v", got[len(want):])
	}
}
