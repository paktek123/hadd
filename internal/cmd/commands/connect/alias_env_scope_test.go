// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// A scope exported in the environment is not sent with an alias, because the
// controller does not resolve an alias in a request that names a scope.
func TestAliasIgnoresScopeFromEnvironment(t *testing.T) {
	var path, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		path, body = r.URL.Path, string(b)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"NotFound","message":"Resource not found."}`))
	}))
	defer srv.Close()
	t.Setenv("HADD_CONNECT_TARGET_SCOPE_ID", "p_1234567890")
	t.Setenv("HADD_TOKEN", "at_1234567890_fake")
	t.Setenv("HADD_KEYRING_TYPE", "none")

	c := &Command{Command: base.NewCommand(cli.NewMockUi()), Func: "connect"}
	c.Run([]string{"prod-db", "-addr", srv.URL, "-token", "env://HADD_TOKEN"})

	assert.Equal(t, "/v1/targets/prod-db:authorize-session", path)
	assert.NotContains(t, body, "p_1234567890")
}

// A scope typed next to an alias is refused.
func TestAliasAndTypedScopeAreRefused(t *testing.T) {
	for _, flag := range []string{"-target-scope-id", "-target-scope-name"} {
		ui := cli.NewMockUi()
		c := &Command{Command: base.NewCommand(ui), Func: "connect"}
		code := c.Run([]string{"prod-db", flag, "p_1234567890"})
		assert.Equal(t, base.CommandUserError, code, flag)
		assert.Contains(t, ui.ErrorWriter.String(), "Cannot specify a Target alias and also other lookup parameters", flag)
	}
}
