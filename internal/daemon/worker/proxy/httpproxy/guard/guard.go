// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guard decides whether a request that arrives on the loopback listener
// of an http target session may be forwarded. The proxy adds a credential to
// what it forwards, so a web page open in the user's browser must not be able
// to use the listener. The rules are those of docs/rfc/http-target.md. Nothing
// calls it yet.
package guard

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ErrRefused is the error of every refused request. It never carries request
// content.
var ErrRefused = errors.New("request refused")

// Check returns nil when r may be forwarded.
//
// Host must name the loopback interface, which stops DNS rebinding. Origin, when
// present, must be the listener itself. Sec-Fetch-Site, when present, must be
// "same-origin" or "none": "same-site" is refused because a page served on
// another port of localhost counts as the same site.
//
// A browser too old to send Sec-Fetch-Site can still send a GET without Origin
// from another local port. Check cannot detect that.
func Check(r *http.Request) error {
	switch {
	case r == nil || r.URL == nil:
		return ErrRefused
	case strings.EqualFold(r.Method, http.MethodConnect):
		return ErrRefused
	case strings.EqualFold(r.Method, http.MethodTrace) || strings.EqualFold(r.Method, "TRACK"):
		// A server answers these with the request headers, which would show
		// the user the injected credential.
		return ErrRefused
	case r.URL.Host != "" || r.URL.Scheme != "":
		// An absolute request target asks this to act as a forward proxy.
		return ErrRefused
	case !loopback(r.Host):
		return ErrRefused
	}
	// The listener speaks plain HTTP, so that is the only origin it has.
	if origin, present, ok := single(r.Header, "Origin"); !ok || (present && !strings.EqualFold(origin, "http://"+r.Host)) {
		return ErrRefused
	}
	if site, present, ok := single(r.Header, "Sec-Fetch-Site"); !ok || (present && site != "same-origin" && site != "none") {
		return ErrRefused
	}
	return nil
}

// loopback reports whether hostport names localhost or a loopback address.
func loopback(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if inner, ok := strings.CutPrefix(host, "["); ok {
		if host, ok = strings.CutSuffix(inner, "]"); !ok {
			return false
		}
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Zone() == "" && ip.IsLoopback()
}

// single returns the only value of a header. ok is false when it is repeated.
func single(h http.Header, name string) (value string, present, ok bool) {
	switch v := h.Values(name); len(v) {
	case 0:
		return "", false, true
	case 1:
		return v[0], true, true
	default:
		return "", true, false
	}
}
