// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/scim/scimhttp"
	"github.com/paktek123/hadd/internal/scim/scimstore"
)

const scimPath = "/scim/v2/"

// newScimHandler returns the handler of SCIM provisioning, or nil when
// scim_public_url is not set. A value that is not a plain https address is an
// error, so that the controller does not start half configured.
func newScimHandler(ctx context.Context, c *Controller, dbase *db.Db) (http.Handler, error) {
	raw := c.conf.RawConfig.Controller.ScimPublicUrl
	if raw == "" {
		return nil, nil
	}
	publicUrl := strings.TrimSuffix(raw, "/")
	u, err := url.Parse(publicUrl)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(publicUrl, "#") {
		return nil, errors.New(`scim_public_url must be an https address without a path, such as "https://hadd.example.com"`)
	}
	store, err := scimstore.NewRepository(ctx, dbase, dbase)
	if err != nil {
		return nil, err
	}
	iamRepo, err := c.IamRepoFn()
	if err != nil {
		return nil, err
	}
	ldapRepo, err := c.LdapRepoFn()
	if err != nil {
		return nil, err
	}
	oidcRepo, err := c.OidcRepoFn()
	if err != nil {
		return nil, err
	}
	return scimhttp.New(ctx, store, iamRepo, publicUrl, scimhttp.WithUsers(scimhttp.Accounts{LDAP: ldapRepo, OIDC: oidcRepo}))
}

type scimQueryKey struct{}

// hideScimQuery takes the query off a SCIM request before it is logged: a
// filter holds user names and external ids.
func hideScimQuery(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" && strings.HasPrefix(path.Clean("/"+r.URL.Path), "/scim/") {
			r = r.Clone(context.WithValue(r.Context(), scimQueryKey{}, r.URL.RawQuery))
			r.URL.RawQuery = ""
		}
		h.ServeHTTP(w, r)
	})
}

// restoreScimQuery puts the query back for the handler.
func restoreScimQuery(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if query, ok := r.Context().Value(scimQueryKey{}).(string); ok {
			r = r.Clone(r.Context())
			r.URL.RawQuery = query
		}
		h.ServeHTTP(w, r)
	})
}
