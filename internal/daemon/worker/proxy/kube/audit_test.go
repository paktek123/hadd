// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recorder struct {
	mu      sync.Mutex
	records []auditRecord
	// failAt makes the n-th write, counted from 1, fail.
	failAt int
}

func (r *recorder) write(_ context.Context, rec auditRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, rec)
	if len(r.records) == r.failAt {
		return errors.New("disk full")
	}
	return nil
}

func (r *recorder) got() []auditRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]auditRecord(nil), r.records...)
}

func TestDescribe(t *testing.T) {
	for _, tt := range []struct {
		method, target string
		want           auditRecord
	}{
		{"GET", "/api/v1/namespaces/a/pods", auditRecord{Verb: "list", ApiVersion: "v1", Resource: "pods", Namespace: "a"}},
		{"GET", "/api/v1/namespaces/a/pods/b", auditRecord{Verb: "get", ApiVersion: "v1", Resource: "pods", Namespace: "a", Name: "b"}},
		{"GET", "/api/v1/pods?watch=true", auditRecord{Verb: "watch", ApiVersion: "v1", Resource: "pods"}},
		{"GET", "/api/v1/pods?watch=false", auditRecord{Verb: "list", ApiVersion: "v1", Resource: "pods"}},
		{"GET", "/api/v1/watch/namespaces/a/pods", auditRecord{Verb: "watch", ApiVersion: "v1", Resource: "pods", Namespace: "a"}},
		{"GET", "/api/v1/namespaces/a", auditRecord{Verb: "get", ApiVersion: "v1", Resource: "namespaces", Namespace: "a", Name: "a"}},
		{"POST", "/apis/apps/v1/namespaces/a/deployments", auditRecord{Verb: "create", ApiGroup: "apps", ApiVersion: "v1", Resource: "deployments", Namespace: "a"}},
		{"PUT", "/api/v1/nodes/n", auditRecord{Verb: "update", ApiVersion: "v1", Resource: "nodes", Name: "n"}},
		{"PATCH", "/api/v1/nodes/n/status", auditRecord{Verb: "patch", ApiVersion: "v1", Resource: "nodes", Name: "n", Subresource: "status"}},
		{"DELETE", "/api/v1/namespaces/a/pods", auditRecord{Verb: "deletecollection", ApiVersion: "v1", Resource: "pods", Namespace: "a"}},
		{"GET", "/version/more?token=x", auditRecord{Verb: "get", PathPrefix: "/version"}},
		{"GET", "/api/v1/namespaces/%FF/pods", auditRecord{Verb: "list", ApiVersion: "v1", Resource: "pods", Namespace: "\uFFFD"}},
	} {
		assert.Equal(t, tt.want, describe(httptest.NewRequest(tt.method, tt.target, nil)), tt.method+" "+tt.target)
	}
}

// send serves one request through an injector of the given session.
func send(t *testing.T, api *apiServer, sessionId string, rec *recorder, method, path, body string) (int, error) {
	t.Helper()
	der, key := testSessionCert(t)
	conn := startInjector(t, api, der, key, func(c *injectedConfig) { c.SessionId, c.Audit = sessionId, rec.write })
	req, err := http.NewRequest(method, "https://127.0.0.1:1"+path, strings.NewReader(body))
	require.NoError(t, err)
	res, err := clientFor(conn, clientTls(t, der, key)).Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, nil
}

func TestInjectorAuditsRequests(t *testing.T) {
	api := newApiServer(t)

	rec := &recorder{}
	status, err := send(t, api, "s_read", rec, "GET", "/api/v1/namespaces/a/pods/b?x=hidden", "")
	require.NoError(t, err)
	assert.Equal(t, 200, status)
	got := rec.got()
	require.Len(t, got, 1)
	assert.Equal(t, "response", got[0].Stage)
	assert.Equal(t, 200, got[0].Status)
	assert.Equal(t, "get", got[0].Verb)
	assert.NotEmpty(t, got[0].RequestId)

	rec = &recorder{}
	_, err = send(t, api, "s_write", rec, "PUT", "/api/v1/namespaces/a/configmaps/c", "hello")
	require.NoError(t, err)
	// The result is written after the response has been sent.
	require.Eventually(t, func() bool { return len(rec.got()) == 2 }, waitFor, tick)
	got = rec.got()
	assert.Equal(t, "request", got[0].Stage)
	assert.Zero(t, got[0].Status)
	assert.Equal(t, "response", got[1].Stage)
	assert.Equal(t, got[0].RequestId, got[1].RequestId)
	assert.Equal(t, 200, got[1].Status)
	assert.EqualValues(t, 5, got[1].RequestBytes)
	assert.EqualValues(t, 2, got[1].ResponseBytes)

	rec = &recorder{}
	status, err = send(t, api, "s_refused", rec, "POST", "/api/v1/namespaces/a/serviceaccounts/d/token", "{}")
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, status)
	got = rec.got()
	require.Len(t, got, 1)
	assert.Equal(t, http.StatusForbidden, got[0].Status)
	assert.Equal(t, "token", got[0].Subresource)
}

func TestInjectorEndsTheSessionWhenAuditFails(t *testing.T) {
	t.Run("before a change", func(t *testing.T) {
		failed := fmt.Sprintf("s_fail_write_%d", time.Now().UnixNano())
		api := newApiServer(t)
		_, err := send(t, api, failed, &recorder{failAt: 1}, "DELETE", "/api/v1/namespaces/a/pods/b", "")
		require.Error(t, err)
		requests, _ := api.seen()
		assert.Empty(t, requests, "nothing is forwarded before its first event")

		der, key := testSessionCert(t)
		_, err = newInjector(injectedConfig{
			Config:      Config{Address: "a:1", ServerName: "b", CAPEM: []byte("x")},
			Certificate: der, PrivateKey: key, Token: "t", Expiration: timeInAnHour(),
			Dial:      testNoDial,
			SessionId: failed, ConnectionId: "sc_2",
			Audit: (&recorder{}).write,
		})
		assert.ErrorIs(t, err, errAuditStopped, "no later connection is served")
	})
	t.Run("on a read", func(t *testing.T) {
		failed := fmt.Sprintf("s_fail_read_%d", time.Now().UnixNano())
		api := newApiServer(t)
		status, err := send(t, api, failed, &recorder{failAt: 1}, "GET", "/api/v1/pods", "")
		if err == nil {
			assert.NotEqual(t, 200, status, "the response is not passed on")
		}

		der, key := testSessionCert(t)
		_, err = newInjector(injectedConfig{
			Config:      Config{Address: "a:1", ServerName: "b", CAPEM: []byte("x")},
			Certificate: der, PrivateKey: key, Token: "t", Expiration: timeInAnHour(),
			Dial:      testNoDial,
			SessionId: failed, ConnectionId: "sc_2",
			Audit: (&recorder{}).write,
		})
		assert.ErrorIs(t, err, errAuditStopped, "no later connection is served")
	})
}

func testEventContext(t *testing.T, auditEnabled bool) (context.Context, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "events")
	e, err := event.NewEventer(hclog.NewNullLogger(), new(sync.Mutex), "test", event.EventerConfig{
		AuditEnabled: auditEnabled,
		Sinks: []*event.SinkConfig{{
			Name:        "file",
			Type:        event.FileSink,
			Format:      event.JSONSinkFormat,
			EventTypes:  []event.Type{event.EveryType},
			FileConfig:  &event.FileSinkTypeConfig{Path: dir, FileName: "events.log"},
			AuditConfig: event.DefaultAuditConfig(),
		}},
	})
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	return ctx, filepath.Join(dir, "events.log")
}

func TestWriteAudit(t *testing.T) {
	ctx, file := testEventContext(t, true)
	require.NoError(t, writeAudit(ctx, auditRecord{
		SessionId: "s_1", ConnectionId: "sc_1", RequestId: "r_1", Stage: "response",
		Verb: "get", ApiVersion: "v1", Resource: "secrets", Namespace: "prod", Name: "db", Status: 200,
	}))
	got, err := os.ReadFile(file)
	require.NoError(t, err)
	// The fields survive the audit filter.
	for _, want := range []string{"kubernetes-request", "s_1", "sc_1", "r_1", `"resource":"secrets"`, `"namespace":"prod"`, `"name":"db"`, `"status":200`} {
		assert.Contains(t, string(got), want)
	}

	ctx, _ = testEventContext(t, false)
	assert.ErrorIs(t, checkAudit(ctx), errAuditDisabled)
	assert.ErrorIs(t, writeAudit(ctx, auditRecord{}), errAuditDisabled)
}

const (
	waitFor = 5 * time.Second
	tick    = 10 * time.Millisecond
)

func timeInAnHour() time.Time { return time.Now().Add(time.Hour) }

func testNoDial(context.Context) (net.Conn, error) { return nil, io.EOF }

func TestInjectorAuditsUpgrades(t *testing.T) {
	api := newApiServer(t)
	der, key := testSessionCert(t)
	rec := &recorder{}
	conn := tls.Client(startInjector(t, api, der, key, func(c *injectedConfig) {
		c.SessionId, c.Audit = fmt.Sprintf("s_upgrade_%d", time.Now().UnixNano()), rec.write
	}), clientTls(t, der, key))
	require.NoError(t, conn.SetDeadline(time.Now().Add(waitFor)))
	_, err := io.WriteString(conn, "GET /api/v1/namespaces/a/pods/b/exec?command=hidden HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	up, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer up.Body.Close()
	_, err = io.WriteString(conn, "hello\n")
	require.NoError(t, err)
	_, err = br.ReadString('\n')
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(rec.got()) == 2 }, waitFor, tick)
	got := rec.got()
	assert.Equal(t, "request", got[0].Stage)
	assert.Equal(t, http.StatusSwitchingProtocols, got[1].Status)
	assert.Equal(t, "exec", got[1].Subresource)
	assert.EqualValues(t, 6, got[1].RequestBytes)
	assert.EqualValues(t, 11, got[1].ResponseBytes)
}
