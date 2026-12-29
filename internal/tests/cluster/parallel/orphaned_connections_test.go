// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package parallel

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/dawdle"
	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/require"
)

// TestSpeedyOrphanedConnectionCleanup tests that we successfully
// clean up connections that are orphaned to a worker that never
// successfully reported a session info.
func TestSpeedyOrphanedConnectionCleanup(t *testing.T) {
	t.Parallel()
	logger := hclog.New(&hclog.LoggerOptions{
		Name:  t.Name(),
		Level: hclog.Trace,
	})

	conf, err := config.DevController()
	require.NoError(t, err)

	pl, err := net.Listen("tcp", "[::1]:0")
	require.NoError(t, err)
	c := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		PublicClusterAddr:      pl.Addr().String(),
		WorkerRPCGracePeriod:   10 * time.Second,
		// Run the scheduler more often to speed up cleanup of orphaned connections
		SchedulerRunJobInterval: 500 * time.Millisecond,
	})

	helper.ExpectWorkers(t, c)

	// Wire up the testing proxies
	require.Len(t, c.ClusterAddrs(), 1)
	proxy, err := dawdle.NewProxy("tcp", "", c.ClusterAddrs()[0],
		dawdle.WithListener(pl),
		dawdle.WithRbufSize(256),
		dawdle.WithWbufSize(256),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = proxy.Close()
	})
	require.NotEmpty(t, proxy.ListenerAddr())

	w := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		WorkerAuthKms:    c.Config().WorkerAuthKms,
		InitialUpstreams: []string{proxy.ListenerAddr()},
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: 10 * time.Second,
		WorkerRPCInterval:                          500 * time.Millisecond,
	})

	helper.ExpectWorkers(t, c, w)

	// Use an independent context for test things that take a context so
	// that we aren't tied to any timeouts in the controller, etc. This
	// can interfere with some of the test operations.
	ctx := context.Background()

	// Connect target
	client := c.Client()
	client.SetToken(c.Token().Token)
	tcl := targets.NewClient(client)
	tgt, err := tcl.Read(ctx, "ttcp_1234567890")
	require.NoError(t, err)
	require.NotNil(t, tgt)

	// Create test server, update default port on target
	ts := helper.NewTestTcpServer(t)
	require.NotNil(t, ts)
	t.Cleanup(ts.Close)
	tgt, err = tcl.Update(ctx, tgt.Item.Id, tgt.Item.Version, targets.WithTcpTargetDefaultPort(ts.Port()), targets.WithSessionConnectionLimit(-1))
	require.NoError(t, err)
	require.NotNil(t, tgt)

	// Authorize and connect
	sess := helper.NewTestSession(ctx, t, tcl, "ttcp_1234567890")
	sConn := sess.Connect(ctx, t)

	// Run initial send/receive test, make sure things are working
	t.Log("running initial send/recv test")
	sConn.TestSendRecvAll(t)

	// Kill the link before the worker has a chance to send a session info
	t.Log("pausing controller/worker link")
	proxy.Pause()
	t.Cleanup(proxy.Resume) // Resume the proxy on cleanup to allow other cleanup to run
	// Registered last, so it runs first, before the link is resumed.
	t.Cleanup(func() {
		if t.Failed() {
			logCleanupState(t, c)
		}
	})

	// Both the worker and the controller should detect that the worker is dead
	// and close the connection.
	sess.ExpectConnectionStateOnWorker(ctx, t, w, session.StatusClosed)
	sess.ExpectConnectionStateOnController(ctx, t, c.Controller().ConnectionRepoFn, session.StatusClosed)
}

// logCleanupState logs what decides whether the controller closes the
// connections of a worker it has lost: the runs of the job that closes them,
// when the workers last reported, and the connections themselves.
func logCleanupState(t *testing.T, c *controller.TestController) {
	t.Helper()
	for _, query := range []string{
		"select now() as now",
		"select * from job_run where job_name = 'session_cleanup'",
		"select * from job where name = 'session_cleanup'",
		"select public_id, update_time from server_worker",
		"select * from server_worker_session_info_request",
		"select public_id, worker_id, closed_reason, connected_time_range, update_time from session_connection",
	} {
		rows, err := db.New(c.DbConn()).Query(context.Background(), query, nil)
		if err != nil {
			t.Logf("%s: %v", query, err)
			continue
		}
		defer rows.Close()
		columns, err := rows.Columns()
		if err != nil {
			t.Logf("%s: %v", query, err)
			continue
		}
		var out strings.Builder
		values := make([]any, len(columns))
		into := make([]any, len(columns))
		for i := range values {
			into[i] = &values[i]
		}
		for rows.Next() {
			if err := rows.Scan(into...); err != nil {
				t.Logf("%s: %v", query, err)
				break
			}
			out.WriteString("\n ")
			for i, column := range columns {
				fmt.Fprintf(&out, " %s=%v", column, values[i])
			}
		}
		if err := rows.Err(); err != nil {
			t.Logf("%s: %v", query, err)
		}
		t.Logf("%s:%s", query, out.String())
	}
}
