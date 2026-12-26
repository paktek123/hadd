// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package kubeproxy_test drives a kubernetes target end to end: a test
// controller and worker, the local session proxy and a fake API server.
//
// The worker relays raw bytes, so TLS is end to end between the client and the
// API server. A target without stored trust material is refused, and the worker
// never relays a kubernetes endpoint as plain tcp (proxy/selection). The API
// does not accept trust material yet, so only a stored target can have it.
package kubeproxy_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/kubernetes"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
)

const apiServerName = "kube.example.test"

// testServerCert returns a CA PEM and a serving certificate for apiServerName,
// both generated for this test only.
func testServerCert(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: apiServerName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{apiServerName}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestKubernetesTargetProxy(t *testing.T) {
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
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, c1, w1)

	// A fake API server that only the stored CA and server name verify.
	caPEM, serving := testServerCert(t)
	var connections atomic.Int32
	apiServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"gitVersion":"v0.0.0-test"}`)
	}))
	apiServer.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			connections.Add(1)
		}
	}
	apiServer.TLS = &tls.Config{Certificates: []tls.Certificate{serving}, MinVersion: tls.VersionTLS12}
	apiServer.StartTLS()
	t.Cleanup(apiServer.Close)
	host, portStr, err := net.SplitHostPort(apiServer.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.ParseUint(portStr, 10, 16)
	require.NoError(t, err)

	client := c1.Client()
	client.SetToken(c1.Token().Token)
	tcl := targets.NewClient(client)
	// The dev resources give the project that holds the default tcp target.
	tcpTarget, err := tcl.Read(c1.Context(), "ttcp_1234567890")
	require.NoError(t, err)

	rw := db.New(c1.DbConn())
	repo, err := target.NewRepository(ctx, rw, rw, c1.Kms())
	require.NoError(t, err)

	// newTarget stores a kubernetes target with trust material. The API does not
	// accept those attributes yet, so it goes through the repository.
	newTarget := func(t *testing.T, name, ca, serverName string) string {
		t.Helper()
		tg, err := target.New(ctx, kubernetes.Subtype, tcpTarget.Item.ScopeId,
			target.WithName(name), target.WithAddress(host), target.WithDefaultPort(uint32(port)))
		require.NoError(t, err)
		require.NoError(t, tg.(*kubernetes.Target).SetTLSTrust(ctx, ca, serverName))
		created, err := repo.CreateTarget(ctx, tg)
		require.NoError(t, err)
		return created.GetPublicId()
	}

	// probe authorizes a session, starts the local proxy and sends one request
	// over TLS, as kubectl would.
	probe := func(t *testing.T, targetId, clientCA string) (string, error) {
		t.Helper()
		sess, err := tcl.AuthorizeSession(c1.Context(), targetId)
		require.NoError(t, err)
		authz, err := sess.GetSessionAuthorization()
		require.NoError(t, err)
		pxyCtx, cancel := context.WithCancel(c1.Context())
		pxy, err := proxy.New(pxyCtx, authz.AuthorizationToken)
		require.NoError(t, err)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); _ = pxy.Start() }()
		defer wg.Wait()
		defer cancel()
		pool := x509.NewCertPool()
		require.True(t, pool.AppendCertsFromPEM([]byte(clientCA)))
		d := &net.Dialer{Timeout: 5 * time.Second}
		conn, err := tls.DialWithDialer(d, "tcp", pxy.ListenerAddress(ctx), &tls.Config{RootCAs: pool, ServerName: apiServerName, MinVersion: tls.VersionTLS12})
		if err != nil {
			return "", err
		}
		defer conn.Close()
		req, err := http.NewRequest(http.MethodGet, "https://"+apiServerName+"/version", nil)
		require.NoError(t, err)
		require.NoError(t, req.Write(conn))
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	refused := func(t *testing.T, targetId string) {
		t.Helper()
		before := connections.Load()
		body, err := probe(t, targetId, caPEM)
		require.Error(t, err)
		assert.Empty(t, body)
		assert.Equal(t, before, connections.Load(), "the API server must not be dialled")
	}

	t.Run("target created through the API has no trust material and is refused", func(t *testing.T) {
		created, err := tcl.Create(c1.Context(), "kubernetes", tcpTarget.Item.ScopeId,
			targets.WithName("from-api"), targets.WithAddress(host),
			targets.WithKubernetesTargetDefaultPort(uint32(port)))
		require.NoError(t, err)
		refused(t, created.Item.Id)
	})
	t.Run("target with trust material is relayed with TLS end to end", func(t *testing.T) {
		body, err := probe(t, newTarget(t, "trusted", caPEM, apiServerName), caPEM)
		require.NoError(t, err)
		assert.Contains(t, body, "v0.0.0-test")
	})
	t.Run("the client verifies the API server itself", func(t *testing.T) {
		otherCA, _ := testServerCert(t)
		body, err := probe(t, newTarget(t, "other-ca-client", caPEM, apiServerName), otherCA)
		require.Error(t, err)
		assert.Empty(t, body)
	})
	// The control shows that the harness does reach the fake API server.
	t.Run("tcp target on the same address reaches the API server", func(t *testing.T) {
		_, err := tcl.Update(c1.Context(), tcpTarget.Item.Id, tcpTarget.Item.Version,
			targets.WithTcpTargetDefaultPort(uint32(port)))
		require.NoError(t, err)
		body, err := probe(t, tcpTarget.Item.Id, caPEM)
		require.NoError(t, err)
		assert.Contains(t, body, "v0.0.0-test")
		assert.Positive(t, connections.Load())
	})
}
