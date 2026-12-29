// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package gitfetch

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/stretchr/testify/require"
)

const script = "echo \"$RB_HOST\"\n"

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// serve publishes the work tree over TLS with git's own http backend, asking
// for a password.
func serve(t *testing.T, work string) Repository {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	require.NoError(t, err)
	root := t.TempDir()
	git(t, root, "clone", "-q", "--bare", work, "repo.git")
	git(t, filepath.Join(root, "repo.git"), "config", "uploadpack.allowReachableSHA1InWant", "true")
	git(t, filepath.Join(root, "repo.git"), "config", "uploadpack.allowFilter", "true")
	backend := &cgi.Handler{
		Path: gitPath, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null"},
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "bot" || pass != "test-password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	t.Setenv("GITFETCH_TEST_PASSWORD", "test-password")
	return Repository{
		URL: s.URL + "/repo.git", Ref: "refs/heads/main", Username: "bot", PasswordRef: "env://GITFETCH_TEST_PASSWORD",
		RootCAs: pool, AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
}

func workTree(t *testing.T) string {
	t.Helper()
	work := t.TempDir()
	git(t, work, "init", "-q", "-b", "main")
	write(t, filepath.Join(work, "rb", "restart.sh"), script)
	require.NoError(t, os.Symlink("restart.sh", filepath.Join(work, "rb", "link.sh")))
	require.NoError(t, os.Symlink("rb", filepath.Join(work, "linkdir")))
	git(t, work, "add", "-A")
	git(t, work, "commit", "-qm", "one")
	return work
}

func fetcher(t *testing.T, r Repository) *Fetcher {
	t.Helper()
	f, err := New(map[string]Repository{"ops": r})
	require.NoError(t, err)
	return f
}

func TestFetchPinnedCommit(t *testing.T) {
	ctx := context.Background()
	work := workTree(t)
	first := git(t, work, "rev-parse", "HEAD")
	write(t, filepath.Join(work, "rb", "restart.sh"), "echo changed\n")
	git(t, work, "commit", "-qam", "two")
	f := fetcher(t, serve(t, work))

	// An older commit is fetched by its id, not the branch head.
	b, pin, err := source.Get(ctx, f, "ops", first, "rb/restart.sh", source.Limits{})
	require.NoError(t, err)
	require.Equal(t, script, string(b))
	require.Equal(t, first, pin.SHA)
	require.NoError(t, source.Verify(pin, b))

	for _, path := range []string{"rb/link.sh", "linkdir/restart.sh", "rb", "rb/none.sh", "rb/restart.sh/x"} {
		_, err := f.Fetch(ctx, "ops", first, path)
		require.ErrorIs(t, err, ErrContent, path)
	}
	_, err = f.Fetch(ctx, "ops", strings.Repeat("a", 40), "rb/restart.sh")
	require.ErrorIs(t, err, ErrUnreachable)
	_, err = f.Fetch(ctx, "ops", "main", "rb/restart.sh")
	require.ErrorIs(t, err, source.ErrInvalidRef)
	_, err = f.Fetch(ctx, "https://example.invalid/x.git", first, "rb/restart.sh")
	require.ErrorIs(t, err, ErrRepository)
}

func TestFetchRefusesUnverifiedOrBlockedServers(t *testing.T) {
	ctx := context.Background()
	work := workTree(t)
	sha := git(t, work, "rev-parse", "HEAD")
	good := serve(t, work)

	untrusted := good
	untrusted.RootCAs = x509.NewCertPool()
	blocked := good
	blocked.AllowCIDRs = nil
	wrong := good
	wrong.PasswordRef = "env://GITFETCH_TEST_WRONG"
	t.Setenv("GITFETCH_TEST_WRONG", "nope-canary")
	unset := good
	unset.PasswordRef = "env://GITFETCH_TEST_UNSET"

	for name, c := range map[string]struct {
		repo Repository
		want error
	}{
		"untrusted certificate": {untrusted, ErrFetch},
		"loopback not allowed":  {blocked, ErrFetch},
		"wrong password":        {wrong, ErrFetch},
		"no password":           {unset, ErrCredential},
	} {
		_, err := fetcher(t, c.repo).Fetch(ctx, "ops", sha, "rb/restart.sh")
		require.ErrorIs(t, err, c.want, name)
		require.NotContains(t, err.Error(), "127.0.0.1", name)
		require.NotContains(t, err.Error(), "canary", name)
	}
}

func TestFetchRefusesSubmodule(t *testing.T) {
	work := workTree(t)
	git(t, work, "update-index", "--add", "--cacheinfo", "160000,"+git(t, work, "rev-parse", "HEAD")+",vendor/sub")
	git(t, work, "commit", "-qm", "submodule")
	sha := git(t, work, "rev-parse", "HEAD")
	_, err := fetcher(t, serve(t, work)).Fetch(context.Background(), "ops", sha, "rb/restart.sh")
	require.ErrorIs(t, err, ErrContent)
}

func TestFetchSizeLimits(t *testing.T) {
	work := workTree(t)
	// Compresses to little, inflates past the limit.
	write(t, filepath.Join(work, "big"), strings.Repeat("\x00", MaxInflated+1))
	git(t, work, "add", "big")
	git(t, work, "commit", "-qm", "big")
	sha := git(t, work, "rev-parse", "HEAD")
	_, err := fetcher(t, serve(t, work)).Fetch(context.Background(), "ops", sha, "rb/restart.sh")
	require.ErrorIs(t, err, ErrTooLarge)
}

func TestFetchRefusesCommitsOutsideTheRef(t *testing.T) {
	ctx := context.Background()
	work := workTree(t)
	first := git(t, work, "rev-parse", "HEAD")
	write(t, filepath.Join(work, "rb", "restart.sh"), "echo two\n")
	git(t, work, "commit", "-qam", "two")
	git(t, work, "tag", "-a", "v1", "-m", "v1", first)
	// A commit the server holds, on a branch that was never merged.
	git(t, work, "checkout", "-qb", "other", first)
	write(t, filepath.Join(work, "rb", "restart.sh"), "echo other\n")
	git(t, work, "commit", "-qam", "other")
	other := git(t, work, "rev-parse", "HEAD")
	repo := serve(t, work)

	got, err := fetcher(t, repo).Fetch(ctx, "ops", first, "rb/restart.sh")
	require.NoError(t, err, "an ancestor of the ref")
	require.Equal(t, script, string(got))

	_, err = fetcher(t, repo).Fetch(ctx, "ops", other, "rb/restart.sh")
	require.ErrorIs(t, err, ErrUnreachable)

	missing := repo
	missing.Ref = "refs/heads/gone"
	_, err = fetcher(t, missing).Fetch(ctx, "ops", first, "rb/restart.sh")
	require.ErrorIs(t, err, ErrUnreachable)

	tagged := repo
	tagged.Ref = "refs/tags/v1"
	_, err = fetcher(t, tagged).Fetch(ctx, "ops", first, "rb/restart.sh")
	require.NoError(t, err, "an annotated tag")
}

func TestNewRefuses(t *testing.T) {
	for name, r := range map[string]Repository{
		"http":           {URL: "http://example.invalid/r.git"},
		"ssh":            {URL: "ssh://git@example.invalid/r.git"},
		"scp form":       {URL: "git@example.invalid:r.git"},
		"file":           {URL: "file:///tmp/r.git"},
		"user in URL":    {URL: "https://u:p@example.invalid/r.git"},
		"query":          {URL: "https://example.invalid/r.git?x=1"},
		"literal secret": {URL: "https://example.invalid/r.git", Username: "u", PasswordRef: "hunter2"},
		"password alone": {URL: "https://example.invalid/r.git", PasswordRef: "env://X"},
		"username alone": {URL: "https://example.invalid/r.git", Username: "u"},
		"no host":        {URL: "https:///r.git"},
		"no ref":         {URL: "https://example.invalid/r.git", Ref: "-"},
		"short ref":      {URL: "https://example.invalid/r.git", Ref: "main"},
		"pull ref":       {URL: "https://example.invalid/r.git", Ref: "refs/pull/1/head"},
	} {
		if r.Ref == "" {
			r.Ref = "refs/heads/main"
		} else if r.Ref == "-" {
			r.Ref = ""
		}
		_, err := New(map[string]Repository{"ops": r})
		require.ErrorIs(t, err, ErrConfig, name)
		require.NotContains(t, err.Error(), "hunter2")
	}
}
