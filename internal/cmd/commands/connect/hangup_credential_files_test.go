// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

//go:build !windows

package connect

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHangupCoversCredentialFiles(t *testing.T) {
	// A terminal hangup must not end the process before the file is removed.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Command{Command: base.NewCommand(cli.NewMockUi()), Func: "postgres", proxyCancel: cancel}
	c.flagDbname = "test"
	stop := c.cancelOnHangupForCredentialFiles()
	defer stop()

	p := &postgresFlags{flagPostgresStyle: "psql"}
	creds := proxy.Credentials{UsernamePassword: []proxy.UsernamePassword{{Username: "test", Password: "test"}}}
	_, envs, _, err := p.buildArgs(c, "5432", "127.0.0.1", "", creds)
	require.NoError(t, err)
	require.Len(t, envs, 1)
	path := strings.TrimPrefix(envs[0], "PGPASSFILE=")
	require.FileExists(t, path)

	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("not cancelled on SIGHUP")
	}
	for _, f := range c.cleanupFuncs {
		require.NoError(t, f())
	}
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWritesCredentialFile(t *testing.T) {
	for _, f := range []string{"ssh", "postgres", "mysql", "cassandra"} {
		assert.True(t, writesCredentialFile(f), f)
	}
	for _, f := range []string{"connect", "http", "mongo", "redis", "rdp", "kube"} {
		assert.False(t, writesCredentialFile(f), f)
	}
}
