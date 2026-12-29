// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package httpproxy_test drives an http target end to end: the API of a test
// controller, a worker, the local session proxy that "hadd connect http" uses
// and an application behind TLS.
package httpproxy_test

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/credentials"
	"github.com/paktek123/hadd/api/credentialstores"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/http"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
	_ "github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/handler"
)

const (
	injectedUser     = "app-user"
	injectedPassword = "canary-app-password"
)

// auditToFile returns an event configuration that writes audit events to the
// file it also returns.
func auditToFile(t *testing.T) (*event.EventerConfig, string) {
	t.Helper()
	dir := t.TempDir()
	return &event.EventerConfig{
		AuditEnabled:        true,
		ErrorEventsDisabled: true,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: dir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	}, filepath.Join(dir, "events.log")
}

func TestHttpTargetProxy(t *testing.T) {
	ctx := context.Background()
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

	// The worker writes the request audit events.
	workerConf, err := config.DevWorker()
	require.NoError(t, err)
	workerConf.Worker.Name = "w1"
	eventing, eventsFile := auditToFile(t)
	workerConf.Eventing = eventing
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Config:           workerConf,
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, c1, w1)

	var (
		mu             sync.Mutex
		authorizations []string
	)
	app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, "hello from the application")
	}))
	t.Cleanup(app.Close)
	reached := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), authorizations...)
	}
	host, portText, err := net.SplitHostPort(app.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.ParseUint(portText, 10, 16)
	require.NoError(t, err)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: app.Certificate().Raw}))

	client := c1.Client()
	client.SetToken(c1.Token().Token)
	tcl := targets.NewClient(client)
	// The dev resources give the project that holds the default tcp target.
	tcpTarget, err := tcl.Read(c1.Context(), "ttcp_1234567890")
	require.NoError(t, err)
	project := tcpTarget.Item.ScopeId

	target, err := tcl.Create(c1.Context(), "http", project,
		targets.WithName("web"), targets.WithAddress(host),
		targets.WithHttpTargetDefaultPort(uint32(port)),
		targets.WithHttpTargetCaCertificate(ca),
		targets.WithSessionConnectionLimit(-1))
	require.NoError(t, err)
	store, err := credentialstores.NewClient(client).Create(c1.Context(), "static", project)
	require.NoError(t, err)
	credential, err := credentials.NewClient(client).Create(c1.Context(), "username_password", store.Item.Id,
		credentials.WithUsernamePasswordCredentialUsername(injectedUser),
		credentials.WithUsernamePasswordCredentialPassword(injectedPassword))
	require.NoError(t, err)
	_, err = tcl.AddCredentialSources(c1.Context(), target.Item.Id, target.Item.Version,
		targets.WithInjectedApplicationCredentialSourceIds([]string{credential.Item.Id}))
	require.NoError(t, err)

	authorized, err := tcl.AuthorizeSession(c1.Context(), target.Item.Id)
	require.NoError(t, err)
	authz, err := authorized.GetSessionAuthorization()
	require.NoError(t, err)
	assert.Empty(t, authz.Credentials, "the user is not given the injected credential")

	proxyCtx, cancel := context.WithCancel(c1.Context())
	pxy, err := proxy.New(proxyCtx, authz.AuthorizationToken)
	require.NoError(t, err)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = pxy.Start() }()
	defer wg.Wait()
	defer cancel()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport}
	base := "http://" + pxy.ListenerAddress(ctx)

	get := func(path string, header http.Header) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(c1.Context(), http.MethodGet, base+path, nil)
		require.NoError(t, err)
		req.Header = header
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(body)
	}

	// The worker adds the credential, in place of what the client sent.
	status, body := get("/admin/secret-segment?token=secret-query", http.Header{"Authorization": {"Bearer from-the-client"}})
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "hello from the application", body)
	require.Len(t, reached(), 1)
	sent := http.Request{Header: http.Header{"Authorization": {reached()[0]}}}
	user, password, ok := sent.BasicAuth()
	require.True(t, ok)
	assert.Equal(t, injectedUser, user)
	assert.Equal(t, injectedPassword, password)

	// Another web page can not use the listener.
	status, _ = get("/admin", http.Header{"Sec-Fetch-Site": {"cross-site"}})
	assert.Equal(t, http.StatusForbidden, status)
	assert.Len(t, reached(), 1, "a refused request is not forwarded")

	// One audit event per forwarded request reaches the configured sink.
	events, err := os.ReadFile(eventsFile)
	require.NoError(t, err)
	for _, want := range []string{"http-request", authz.SessionId, `"method":"GET"`, `"path_prefix":"/admin"`, `"status":200`} {
		assert.Contains(t, string(events), want)
	}
	for _, secret := range []string{"secret-segment", "secret-query", injectedPassword, "from-the-client"} {
		assert.NotContains(t, string(events), secret)
	}
}
