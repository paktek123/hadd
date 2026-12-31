// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The server answers below are the service's own messages, so that the field
// names the client reads are the ones the controller writes.
func TestRunCommands(t *testing.T) {
	var method, uri, body string
	answers := map[string]proto.Message{
		"/v1/runbooks/rb_1234567890:execute": &pbs.RequestRunbookRunResponse{RunId: "rbap_1234567890"},
		"/v1/runbooks/runs": &pbs.ListRunbookRunsResponse{Items: []*pbs.RunbookRunSummary{
			{Id: "rbap_1234567890", RunbookId: "rb_1234567890", RequesterId: "u_1234567890", SessionId: "s_1234567890", Status: "pending"},
		}},
		"/v1/runbooks/runs/rbap_1234567890:read": &pbs.ShowRunbookRunResponse{
			Id: "rbap_1234567890", Name: "restart\x1b[2J", CommitSha: "0123456789abcdef0123456789abcdef01234567", ScriptSha256: "abc123",
			Parameters: []*pbs.RunbookRunParameter{{Name: "SERVICE", Value: "api\nID: forged\u202e", DefaultValue: "web", HasDefault: true}},
		},
		"/v1/runbooks/runs/rbap_1234567890:approve": &pbs.DecideRunbookRunResponse{},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		method, uri, body = r.Method, r.URL.RequestURI(), string(sent)
		answer, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(answer)
		assert.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	t.Cleanup(server.Close)
	t.Setenv("HADD_RUN_TEST_TOKEN", "at_1234567890_test")

	run := func(fn string, args ...string) (int, string, string) {
		t.Helper()
		method, uri, body = "", "", ""
		ui := cli.NewMockUi()
		cmd := &RunCommand{Command: base.NewCommand(ui), Func: fn}
		code := cmd.Run(append([]string{"-addr", server.URL, "-token", "env://HADD_RUN_TEST_TOKEN", "-keyring-type", "none"}, args...))
		return code, ui.OutputWriter.String(), ui.ErrorWriter.String()
	}

	code, out, errOut := run("run", "-id", "rb_1234567890", "-session-id", "s_1234567890", "-param", "SERVICE=api", "-param", "FLAGS= -v = 1 ", "-ttl", "30m")
	require.Zero(t, code, errOut)
	assert.Equal(t, "POST", method)
	assert.Equal(t, "/v1/runbooks/rb_1234567890:execute", uri)
	assert.JSONEq(t, `{"session_id":"s_1234567890","parameters":{"SERVICE":"api","FLAGS":" -v = 1 "},"ttl_seconds":1800}`, body)
	assert.Contains(t, out, "rbap_1234567890")
	assert.Contains(t, out, connectHint)

	code, out, errOut = run("list-runs", "-scope-id", "p_1234567890")
	require.Zero(t, code, errOut)
	assert.Equal(t, "/v1/runbooks/runs?scope_id=p_1234567890", uri)
	for _, want := range []string{"rbap_1234567890", "pending", "u_1234567890", "s_1234567890"} {
		assert.Contains(t, out, want)
	}

	code, out, errOut = run("read-run", "-id", "rbap_1234567890")
	require.Zero(t, code, errOut)
	assert.Equal(t, "POST", method)
	assert.Contains(t, out, `SERVICE = "api\nID: forged\u202e" (default "web")`)
	assert.Contains(t, out, "abc123")
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\u202e")

	for fn, approve := range map[string]string{"approve-run": "true", "deny-run": "false"} {
		code, _, errOut = run(fn, "-id", "rbap_1234567890")
		require.Zero(t, code, errOut)
		assert.Equal(t, "/v1/runbooks/runs/rbap_1234567890:approve", uri)
		assert.JSONEq(t, `{"approve":`+approve+`}`, body)
	}

	// Refused before anything is sent.
	for _, args := range [][]string{
		{"-session-id", "s_1234567890"},
		{"-id", "rb_1234567890"},
		{"-id", "rb_1234567890", "-session-id", "s_1234567890", "-param", "SERVICE"},
		{"-id", "rb_1234567890", "-session-id", "s_1234567890", "-param", "=api"},
		{"-id", "rb_1234567890", "-session-id", "s_1234567890", "-param", "A=1", "-param", "A=2"},
		{"-id", "rb_1234567890", "-session-id", "s_1234567890", "-ttl", "169h"},
		{"-id", "rb_1234567890", "-session-id", "s_1234567890", "-ttl", "-1h"},
		{"-id", "rb_1234567890", "-session-id", "s_1234567890", "extra"},
	} {
		code, out, errOut = run("run", args...)
		assert.NotZero(t, code, args)
		assert.NotContains(t, out+errOut, "=2", "a parameter value is not printed")
		assert.Empty(t, uri, args)
	}
}
