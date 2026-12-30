// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/roles"
	apisessions "github.com/paktek123/hadd/api/sessions"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/commands/sessionscmd"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/controller/observing"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A session of a target that requires a moderator carries no connection unless
// one is watching. This uses a tcp target to drive who is watching and when, so
// the requirement is written to the database and the sessions are treated as
// recorded by the service that issues and confirms the moderator's token. The
// sshrecording tests cover an ssh target set through the API.
func TestModeratedSession(t *testing.T) {
	logger := hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error})
	conf, err := config.DevController()
	require.NoError(t, err)
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		WorkerRPCGracePeriod:   helper.DefaultControllerRPCGracePeriod,
	})
	helper.ExpectWorkers(t, c1)
	workerConf, err := config.DevWorker()
	require.NoError(t, err)
	workerConf.Worker.Name = "w1"
	eventsDir := t.TempDir()
	workerConf.Eventing = &event.EventerConfig{
		AuditEnabled:        true,
		ErrorEventsDisabled: true,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: eventsDir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	}
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Config:           workerConf,
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, c1, w1)

	// The controller's own service, over the same database.
	rw := db.New(c1.DbConn())
	svc, err := observing.New(rw, rw, c1.Controller().SessionRepoFn, c1.Controller().TargetRepoFn, c1.Controller().IamRepoFn)
	require.NoError(t, err)
	observing.TestSetRecorded(t, svc, true)
	var workerId string
	sqlDB, err := c1.DbConn().SqlDB(t.Context())
	require.NoError(t, err)
	require.NoError(t, sqlDB.QueryRowContext(t.Context(), `select public_id from server_worker where name = 'w1'`).Scan(&workerId))
	w1.SetObserveConfirmer(func(ctx context.Context, presented string, attached bool) (observe.Authorization, error) {
		c, err := svc.Confirm(ctx, presented, workerId, attached)
		if err != nil {
			return observe.Authorization{}, err
		}
		return observe.Authorization{SessionId: c.SessionId, UserId: c.UserId, Role: c.Role, Expiry: c.Expiry, ModerationRequired: c.ModerationRequired}, nil
	})

	// The target echoes what it is sent.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	admin := c1.Client()
	admin.SetToken(c1.Token().Token)
	tgt, err := targets.NewClient(admin).Create(t.Context(), "tcp", "p_1234567890",
		targets.WithName("moderated"), targets.WithAddress("127.0.0.1"),
		targets.WithTcpTargetDefaultPort(uint32(echo.Addr().(*net.TCPAddr).Port)),
		targets.WithSessionConnectionLimit(-1))
	require.NoError(t, err)
	_, err = rw.Exec(t.Context(), `insert into target_moderation_requirement (target_id) values (?)`, []any{tgt.Item.Id})
	require.NoError(t, err)

	// Someone else than the moderator is the user of the session.
	user := c1.UnprivilegedToken()
	rc := roles.NewClient(admin)
	role, err := rc.Create(t.Context(), "p_1234567890")
	require.NoError(t, err)
	withPrincipals, err := rc.AddPrincipals(t.Context(), role.Item.Id, role.Item.Version, []string{user.UserId})
	require.NoError(t, err)
	_, err = rc.AddGrants(t.Context(), role.Item.Id, withPrincipals.Item.Version, []string{"ids=*;type=target;actions=authorize-session"})
	require.NoError(t, err)
	asUser := c1.Client()
	asUser.SetToken(user.Token)
	// newSession authorizes a session of the user's and gives what connects to
	// it and what moderates it. The client of a session stops for good once a
	// connection of it fails, so each part of the test has its own. Its
	// teardown, which would cancel the session, is left out.
	type live struct {
		id string
		// leave ends the client of the session.
		leave func()
		// other connects as a second client of the same session.
		other    func() (net.Conn, error)
		connect  func() (net.Conn, error)
		moderate func() (stop func())
	}
	echoes := func(c net.Conn) error {
		if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return err
		}
		if _, err := c.Write([]byte("hello")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 5))
		return err
	}
	newSession := func() live {
		authorized, err := targets.NewClient(asUser).AuthorizeSession(t.Context(), tgt.Item.Id)
		require.NoError(t, err)
		authz, err := authorized.GetSessionAuthorization()
		require.NoError(t, err)
		sid := authz.SessionId

		client := func() (func() (net.Conn, error), func()) {
			ctx, stopProxy := context.WithCancel(t.Context())
			pxy, err := proxy.New(ctx, authz.AuthorizationToken)
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() { done <- pxy.Start(proxy.WithSkipSessionTeardown(true)) }()
			t.Cleanup(func() { stopProxy(); <-done })
			lctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			local := pxy.ListenerAddress(lctx)
			require.NotEmpty(t, local)
			return func() (net.Conn, error) {
				c, err := net.Dial("tcp", local)
				if err != nil {
					return nil, err
				}
				t.Cleanup(func() { _ = c.Close() })
				return c, echoes(c)
			}, stopProxy
		}
		connect, leave := client()

		return live{
			id:      sid,
			leave:   leave,
			connect: connect,
			other: func() (net.Conn, error) {
				c, _ := client()
				return c()
			},
			moderate: func() func() {
				grant, reason, err := svc.Issue(t.Context(), observation.Moderator, sid, observing.Observer{
					UserId: c1.Token().UserId, AuthTokenId: c1.Token().Id, AccountId: c1.Token().AccountId,
				})
				require.NoError(t, err, reason)
				require.Len(t, grant.Addresses, 1)
				ctx, cancel := context.WithCancel(t.Context())
				left := make(chan struct{})
				go func() {
					defer close(left)
					_, _ = sessionscmd.Watch(ctx, &apisessions.ObservationTicket{
						SessionId:        sid,
						ObservationToken: grant.Token,
						Certificate:      grant.Certificate,
						WorkerAddresses:  grant.Addresses,
					}, io.Discard)
				}()
				stop := sync.OnceFunc(func() {
					cancel()
					<-left
				})
				t.Cleanup(stop)
				require.Eventually(t, func() bool { return w1.Observers().Moderated(sid) }, 10*time.Second, 20*time.Millisecond)
				return stop
			},
		}
	}
	// ends waits for a connection to be closed from the other side.
	ends := func(c net.Conn) {
		t.Helper()
		require.NoError(t, c.SetReadDeadline(time.Now().Add(10*time.Second)))
		_, err := c.Read(make([]byte, 1))
		require.Error(t, err)
		var ne net.Error
		assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the connection stayed open")
	}

	// A moderator is shown nothing of a tcp session, so none is carried.
	s := newSession()
	s.moderate()
	_, err = s.connect()
	require.Error(t, err, "a session no moderator can see was carried")
	// The rest is about who is watching, for which a tcp target stands in.
	w1.RelayModeratedSessions()

	// A connection is held until a moderator attaches.
	s = newSession()
	answered := make(chan error, 1)
	var early net.Conn
	go func() {
		var err error
		early, err = s.connect()
		answered <- err
	}()
	select {
	case err := <-answered:
		t.Fatalf("answered with no moderator: %v", err)
	case <-time.After(2 * time.Second):
	}
	s.moderate()
	select {
	case err := <-answered:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the held connection was not carried")
	}
	require.NoError(t, echoes(early))

	// held connects to a session nobody moderates and gives its answer.
	held := func(s live) <-chan error {
		answered := make(chan error, 1)
		go func() {
			_, err := s.connect()
			answered <- err
		}()
		select {
		case err := <-answered:
			t.Fatalf("answered with no moderator: %v", err)
		case <-time.After(time.Second):
		}
		return answered
	}
	refused := func(sid string) {
		t.Helper()
		require.Eventually(t, func() bool {
			events, err := os.ReadFile(filepath.Join(eventsDir, "events.log"))
			if err != nil {
				return false
			}
			for _, line := range strings.Split(string(events), "\n") {
				if strings.Contains(line, "connection_refused") && strings.Contains(line, sid) {
					return true
				}
			}
			return false
		}, 15*time.Second, 100*time.Millisecond, "the worker still holds the connection")
	}
	// The client gives up.
	s = newSession()
	held(s)
	s.leave()
	refused(s.id)
	// The session is canceled.
	s = newSession()
	pending := held(s)
	current, err := apisessions.NewClient(admin).Read(t.Context(), s.id)
	require.NoError(t, err)
	_, err = apisessions.NewClient(admin).Cancel(t.Context(), s.id, current.Item.Version)
	require.NoError(t, err)
	select {
	case err := <-pending:
		require.Error(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("a canceled session is still held")
	}
	refused(s.id)

	// The last moderator leaves.
	s = newSession()
	stop := s.moderate()
	conn, err := s.connect()
	require.NoError(t, err)
	stop()
	ends(conn)
	// A client without the token the session was activated with is turned away
	// at once, not held for a moderator.
	started := time.Now()
	_, err = s.other()
	require.Error(t, err)
	assert.Less(t, time.Since(started), 5*time.Second, "another client was held")

	// The controller ends the connections too, should a worker not: the
	// moderator is still attached, but the controller no longer counts them.
	s = newSession()
	s.moderate()
	conn, err = s.connect()
	require.NoError(t, err)
	_, err = rw.Exec(t.Context(), `update session_moderation set moderator_until = now() - interval '1 second' where session_id = ?`, []any{s.id})
	require.NoError(t, err)
	ends(conn)
}
