// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package gitfetch is the Git implementation of source.Fetcher
// (docs/rfc/runbooks.md, "Source of runbooks"). It reads one commit of a
// repository the operator has listed, into memory, over verified HTTPS through
// the guarded dialer. Nothing is checked out, so no hook, filter or submodule
// ever runs and no link is followed. SSH is not supported.
//
// The controller uses it to verify runbook scripts.
package gitfetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/paktek123/hadd/internal/netguard"
	"github.com/paktek123/hadd/internal/runbook/source"
)

const (
	// MaxDownload bounds the bytes read from a repository server per fetch.
	MaxDownload = 32 << 20
	// MaxInflated bounds the total size of the objects in a fetched commit.
	MaxInflated = 64 << 20
	// DefaultTimeout bounds one fetch.
	DefaultTimeout = time.Minute
	// maxTreeEntries bounds the walk of a commit's tree.
	maxTreeEntries = source.DefaultMaxFiles
)

// Errors. None contains a URL, a credential or anything the server sent.
var (
	ErrConfig      = errors.New("gitfetch: invalid repository configuration")
	ErrRepository  = errors.New("gitfetch: repository is not allowed")
	ErrCredential  = errors.New("gitfetch: the credential reference cannot be read")
	ErrFetch       = errors.New("gitfetch: could not fetch the commit")
	ErrTooLarge    = errors.New("gitfetch: the repository exceeds a size limit")
	ErrContent     = errors.New("gitfetch: the commit cannot be used (submodule, link, missing file or too many files)")
	ErrUnreachable = errors.New("gitfetch: the commit is not in the history of the configured ref")
)

// Repository is one entry of the operator's allow-list.
type Repository struct {
	// URL is an https URL with no user, query or fragment.
	URL string
	// Ref is the full name of a branch or tag, such as refs/heads/main. Only a
	// commit in its history can be fetched: a server can serve commits that
	// were never merged, such as those of a fork.
	Ref string
	// Username and PasswordRef are optional and go together. PasswordRef is an
	// env:// or file:// reference, read at each fetch.
	Username    string
	PasswordRef string
	// RootCAs verifies the server. Nil uses the system roots.
	RootCAs *x509.CertPool
	// AllowCIDRs permits addresses the guarded dialer blocks by default.
	AllowCIDRs []netip.Prefix
}

// Fetcher fetches from the listed repositories. It is safe for concurrent use.
type Fetcher struct {
	repos map[string]Repository
}

var (
	_ source.Fetcher     = (*Fetcher)(nil)
	_ source.TreeCounter = (*Fetcher)(nil)
)

// New returns a Fetcher for the allow-list, keyed by repository identifier. The
// identifier is what source.Fetcher calls the repository URL, so a caller can
// never name a URL of its own.
func New(repos map[string]Repository) (*Fetcher, error) {
	f := &Fetcher{repos: make(map[string]Repository, len(repos))}
	for id, r := range repos {
		u, err := url.Parse(r.URL)
		if id == "" || err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, ErrConfig
		}
		if !validRef(r.Ref) {
			return nil, ErrConfig
		}
		if (r.Username == "") != (r.PasswordRef == "") {
			return nil, ErrConfig
		}
		if r.PasswordRef != "" && !strings.HasPrefix(r.PasswordRef, "env://") && !strings.HasPrefix(r.PasswordRef, "file://") {
			return nil, ErrConfig
		}
		f.repos[id] = r
	}
	return f, nil
}

func validRef(ref string) bool {
	return (strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/")) &&
		plumbing.ReferenceName(ref).Validate() == nil
}

// Fetch returns the bytes of the regular file at path in commit sha.
func (f *Fetcher) Fetch(ctx context.Context, repository, sha, path string) ([]byte, error) {
	if err := source.ValidatePath(path); err != nil {
		return nil, err
	}
	c, err := f.commit(ctx, repository, sha)
	if err != nil {
		return nil, err
	}
	return c.file(path, source.DefaultMaxScriptBytes)
}

// FileCount returns the number of entries in the tree of commit sha.
func (f *Fetcher) FileCount(ctx context.Context, repository, sha string) (int, error) {
	c, err := f.commit(ctx, repository, sha)
	if err != nil {
		return 0, err
	}
	return c.entries(maxTreeEntries)
}

// commit downloads exactly one commit, with its trees and files, into memory.
func (f *Fetcher) commit(ctx context.Context, repository, sha string) (*commit, error) {
	if f == nil {
		return nil, ErrRepository
	}
	repo, ok := f.repos[repository]
	if !ok {
		return nil, ErrRepository
	}
	if err := source.ValidateSHA(sha); err != nil {
		return nil, err
	}

	var auth transport.AuthMethod
	if repo.PasswordRef != "" {
		password, err := parseutil.ParsePath(repo.PasswordRef)
		if err != nil || strings.TrimSpace(password) == "" {
			return nil, ErrCredential
		}
		auth = &githttp.BasicAuth{Username: repo.Username, Password: strings.TrimSpace(password)}
	}

	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	dialer := &netguard.Dialer{Resolver: net.DefaultResolver, Allow: repo.AllowCIDRs, Timeout: 10 * time.Second}
	base := &http.Transport{
		// No proxy: it would connect for us, past the guarded dialer.
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: repo.RootCAs},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	defer base.CloseIdleConnections()
	limited := &limitTransport{next: base, ctx: ctx, left: MaxDownload}
	client := githttp.NewClientWithOptions(
		&http.Client{Transport: limited},
		&githttp.ClientOptions{RedirectPolicy: githttp.NoFollowRedirects},
	)

	endpoint, err := transport.NewEndpoint(repo.URL)
	if err != nil {
		return nil, ErrFetch
	}
	session, err := client.NewUploadPackSession(endpoint, auth)
	if err != nil {
		return nil, ErrFetch
	}
	defer session.Close()
	refs, err := session.AdvertisedReferencesContext(ctx)
	if err != nil {
		return nil, limited.err(ErrFetch)
	}

	want := plumbing.NewHash(sha)
	if err := checkReachable(ctx, client, endpoint, auth, refs, repo.Ref, want); err != nil {
		return nil, limited.err(err)
	}

	req := packp.NewUploadPackRequest()
	req.Wants = []plumbing.Hash{want}
	req.Depth = packp.DepthCommits(1)
	if !refs.Capabilities.Supports(capability.Shallow) {
		return nil, ErrFetch
	}
	if err := req.Capabilities.Set(capability.Shallow); err != nil {
		return nil, ErrFetch
	}
	if refs.Capabilities.Supports(capability.OFSDelta) {
		if err := req.Capabilities.Set(capability.OFSDelta); err != nil {
			return nil, ErrFetch
		}
	}
	res, err := session.UploadPack(ctx, req)
	if err != nil {
		return nil, limited.err(ErrFetch)
	}
	defer res.Close()
	c, err := readPack(res, want)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, ErrTooLarge
		}
		return nil, limited.err(fmt.Errorf("%w: unusable response", ErrFetch))
	}
	return c, nil
}

// checkReachable refuses a commit that is not in the history of ref. It
// downloads that history as commits only, so the server has to allow object
// filters (git's uploadpack.allowFilter). A history past the size limits, or
// that the server holds only in part, refuses the commit.
func checkReachable(ctx context.Context, client transport.Transport, endpoint *transport.Endpoint, auth transport.AuthMethod,
	refs *packp.AdvRefs, ref string, want plumbing.Hash,
) error {
	tip, ok := refs.Peeled[ref]
	if !ok {
		tip, ok = refs.References[ref]
	}
	if !ok {
		return ErrUnreachable
	}
	if tip == want {
		return nil
	}
	if !refs.Capabilities.Supports(capability.Filter) {
		return ErrFetch
	}
	session, err := client.NewUploadPackSession(endpoint, auth)
	if err != nil {
		return ErrFetch
	}
	defer session.Close()
	if _, err := session.AdvertisedReferencesContext(ctx); err != nil {
		return ErrFetch
	}
	req := packp.NewUploadPackRequest()
	// The advertised id of the ref, which is a tag object for an annotated tag.
	req.Wants = []plumbing.Hash{refs.References[ref]}
	req.Filter = packp.FilterTreeDepth(0)
	for _, c := range []capability.Capability{capability.Filter, capability.OFSDelta} {
		if !refs.Capabilities.Supports(c) {
			continue
		}
		if err := req.Capabilities.Set(c); err != nil {
			return ErrFetch
		}
	}
	res, err := session.UploadPack(ctx, req)
	if err != nil {
		return ErrFetch
	}
	defer res.Close()
	return walkHistory(res, tip, want)
}
