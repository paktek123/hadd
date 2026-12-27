// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package rewrite changes the headers of an http target session so that the
// application works through the loopback listener and its cookies stay apart
// from those of other applications, as set out in docs/rfc/http-target.md.
// Nothing calls it yet.
//
// Browsers do not keep cookies apart by port. Every cookie passed to the client
// therefore gets a name prefix unique to the target, and only cookies with that
// prefix are sent upstream. Response bodies are not rewritten.
package rewrite

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Rewriter rewrites the headers of the sessions of one target.
type Rewriter struct {
	prefix string
	scheme string
	host   string
}

// New returns the rewriter of a target. upstream is the origin of the
// application, as the application names itself.
func New(targetId string, upstream *url.URL) (*Rewriter, error) {
	if targetId == "" {
		return nil, errors.New("rewrite: no target id")
	}
	if upstream == nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Hostname() == "" {
		return nil, errors.New("rewrite: the upstream must be an http or https origin")
	}
	sum := sha256.Sum256([]byte(targetId))
	return &Rewriter{
		prefix: "hadd_" + hex.EncodeToString(sum[:8]) + "_",
		scheme: upstream.Scheme,
		host:   canonicalHost(upstream),
	}, nil
}

// canonicalHost is the host and port of u in lower case, with the default port
// of the scheme made explicit.
func canonicalHost(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) + " " + port
}

// Request removes every cookie that did not come through this target from the
// headers of a request, and restores the names of the others.
func (r *Rewriter) Request(h http.Header) {
	var kept []string
	for _, line := range h.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			rest, ok := strings.CutPrefix(strings.TrimSpace(pair), r.prefix)
			// A cookie needs a name once the prefix is gone.
			if ok && strings.Index(rest, "=") > 0 {
				kept = append(kept, rest)
			}
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

// Response rewrites the Set-Cookie and Location headers of a response.
func (r *Rewriter) Response(h http.Header) {
	lines := h.Values("Set-Cookie")
	h.Del("Set-Cookie")
	for _, line := range lines {
		if c, ok := r.setCookie(line); ok {
			h.Add("Set-Cookie", c)
		}
	}
	if loc := h.Get("Location"); loc != "" {
		h.Set("Location", r.location(loc))
	}
}

// setCookie prefixes the name of a Set-Cookie line and drops its Domain
// attribute. A line without a name is dropped, since it can not be prefixed.
func (r *Rewriter) setCookie(line string) (string, bool) {
	parts := strings.Split(line, ";")
	name, value, ok := strings.Cut(parts[0], "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return "", false
	}
	out := []string{r.prefix + name + "=" + value}
	for _, attr := range parts[1:] {
		key, _, _ := strings.Cut(attr, "=")
		if strings.EqualFold(strings.TrimSpace(key), "Domain") {
			continue
		}
		out = append(out, attr)
	}
	return strings.Join(out, ";"), true
}

// location makes a URL on the upstream origin relative, so that the browser
// stays on the listener. Any other value is returned unchanged.
func (r *Rewriter) location(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return value
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = r.scheme
	}
	abs := *u
	abs.Scheme = scheme
	if scheme != r.scheme || canonicalHost(&abs) != r.host {
		return value
	}
	rel := url.URL{
		Path: u.Path, RawPath: u.RawPath,
		RawQuery: u.RawQuery, ForceQuery: u.ForceQuery,
		Fragment: u.Fragment, RawFragment: u.RawFragment,
	}
	out := rel.String()
	switch {
	case !strings.HasPrefix(out, "/"):
		return "/" + out
	case strings.HasPrefix(out, "//"):
		// A browser would read this as a URL of another host.
		return "/." + out
	}
	return out
}
