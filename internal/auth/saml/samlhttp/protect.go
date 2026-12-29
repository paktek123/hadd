// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlhttp

import (
	"net/http"
	"slices"
)

const contentSecurityPolicy = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// Protect keeps the security headers of the browser pages when something inside
// next, such as the listener's custom response headers, replaces them as the
// response is written. It must be the outermost handler. Other routes are not
// touched.
func Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		match := route.FindStringSubmatch(r.URL.Path)
		if match == nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&protected{ResponseWriter: w, step: match[2]}, r)
	})
}

type protected struct {
	http.ResponseWriter
	step  string
	wrote bool
}

// WriteHeader implements http.ResponseWriter.
func (p *protected) WriteHeader(status int) {
	if !p.wrote {
		p.wrote = status >= http.StatusOK
		header := p.Header()
		// A browser enforces every policy it gets, so the configured one stays.
		if !slices.Contains(header.Values("Content-Security-Policy"), contentSecurityPolicy) {
			header.Add("Content-Security-Policy", contentSecurityPolicy)
		}
		header.Set("Cache-Control", "no-store")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		// Under no-referrer a browser posts the confirmation form with
		// "Origin: null", which confirm refuses.
		policy := "no-referrer"
		if p.step == "callback" && status == http.StatusOK {
			policy = "same-origin"
		}
		header.Set("Referrer-Policy", policy)
	}
	p.ResponseWriter.WriteHeader(status)
}

// Write implements http.ResponseWriter.
func (p *protected) Write(b []byte) (int, error) {
	if !p.wrote {
		p.WriteHeader(http.StatusOK)
	}
	return p.ResponseWriter.Write(b)
}
