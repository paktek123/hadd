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

// setupScim sets what SCIM provisioning needs. The SCIM routes are only served
// when scim_public_url is set. A value that is not a plain https address is an
// error, so that the controller does not start half configured.
func setupScim(ctx context.Context, c *Controller, dbase *db.Db) error {
	store, err := scimstore.NewRepository(ctx, dbase, dbase)
	if err != nil {
		return err
	}
	c.scimStore = store
	raw := c.conf.RawConfig.Controller.ScimPublicUrl
	if raw == "" {
		return nil
	}
	publicUrl := strings.TrimSuffix(raw, "/")
	u, err := url.Parse(publicUrl)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(publicUrl, "#") {
		return errors.New(`scim_public_url must be an https address without a path, such as "https://hadd.example.com"`)
	}
	iamRepo, err := c.IamRepoFn()
	if err != nil {
		return err
	}
	ldapRepo, err := c.LdapRepoFn()
	if err != nil {
		return err
	}
	oidcRepo, err := c.OidcRepoFn()
	if err != nil {
		return err
	}
	h, err := scimhttp.New(ctx, store, iamRepo, publicUrl, scimhttp.WithUsers(scimhttp.Accounts{LDAP: ldapRepo, OIDC: oidcRepo}))
	if err != nil {
		return err
	}
	c.scimLimiter, err = newScimRateLimit(store.ActiveTokenDigests, c.conf.RawConfig.Controller.ApiRateLimitDisable)
	if err != nil {
		return err
	}
	c.scimHandler, c.scimURL = limitScim(ctx, c.scimLimiter, h), publicUrl
	return nil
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
