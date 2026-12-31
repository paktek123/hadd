// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRealServer runs sqlcmd through the relay against a real SQL Server
// (.github/workflows/mssql-relay-e2e.yml). It is skipped without one.
//
// MSSQL_E2E_ADDR is the server, MSSQL_E2E_CA_FILE and MSSQL_E2E_SERVER_NAME
// verify it, MSSQL_E2E_PASSWORD is that of sa and MSSQL_E2E_SQLCMD the command
// that runs the ODBC sqlcmd on this host's network.
func TestRealServer(t *testing.T) {
	addr := os.Getenv("MSSQL_E2E_ADDR")
	if addr == "" {
		t.Skip("MSSQL_E2E_ADDR is not set")
	}
	caPEM, err := os.ReadFile(os.Getenv("MSSQL_E2E_CA_FILE"))
	require.NoError(t, err)
	password := os.Getenv("MSSQL_E2E_PASSWORD")
	require.NotEmpty(t, password)
	sqlcmd := strings.Fields(os.Getenv("MSSQL_E2E_SQLCMD"))
	require.NotEmpty(t, sqlcmd)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var (
		mu      sync.Mutex
		records []queryaudit.Record
		served  []error
	)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				err := Serve(ctx, conn, Config{
					SessionId: "s_e2e", ConnectionId: "sc_e2e", User: "sa", Password: password,
					CAPEM: caPEM, ServerName: os.Getenv("MSSQL_E2E_SERVER_NAME"),
					Dial: func(ctx context.Context) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
					},
					Audit: func(_ context.Context, r queryaudit.Record) error {
						mu.Lock()
						defer mu.Unlock()
						records = append(records, r)
						return nil
					},
				})
				mu.Lock()
				defer mu.Unlock()
				served = append(served, err)
			}()
		}
	}()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	// The client knows neither the user nor the password of the server.
	run := func(query string) (string, error) {
		args := append(sqlcmd[1:len(sqlcmd):len(sqlcmd)],
			"-S", "tcp:127.0.0.1,"+port, "-U", "nobody", "-P", "not-the-password",
			"-No", "-b", "-d", "tempdb", "-h", "-1", "-W", "-Q", query)
		out, err := exec.CommandContext(ctx, sqlcmd[0], args...).CombinedOutput()
		return string(out), err
	}

	out, err := run("set nocount on; select suser_name(), db_name()")
	mu.Lock()
	failures := served
	mu.Unlock()
	require.NoError(t, err, "%s %v", out, failures)
	assert.Contains(t, out, "sa tempdb")

	// A large response crosses many packets.
	out, err = run("set nocount on; select replicate(cast('x' as varchar(max)), 100000)")
	require.NoError(t, err, out)
	assert.Contains(t, out, "xxxxxxxx")

	out, err = run("begin transaction; create table #t (i int); commit")
	require.NoError(t, err, out)
	out, err = run("select * from no_such_table")
	require.Error(t, err, out)

	mu.Lock()
	defer mu.Unlock()
	var verbs, outcomes []string
	for _, r := range records {
		if r.Outcome != queryaudit.OutcomeSent {
			verbs, outcomes = append(verbs, r.Verb), append(outcomes, r.Outcome)
		}
	}
	require.Len(t, outcomes, 4, "%v", records)
	assert.Equal(t, []string{"set", "set", "begin", "select"}, verbs)
	assert.Equal(t, []string{"ok", "ok", "ok", "error"}, outcomes)
}
