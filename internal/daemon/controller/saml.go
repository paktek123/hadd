// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"net/http"

	"github.com/paktek123/hadd/internal/auth/saml/samlflow"
	"github.com/paktek123/hadd/internal/auth/saml/samlhttp"
	"github.com/paktek123/hadd/internal/auth/saml/samllogin"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/ratelimit"
)

// newSamlLogin builds the browser side of SAML logins and the store of its
// state.
func (c *Controller) newSamlLogin(ctx context.Context, dbase *db.Db) (*samlhttp.Handler, *samlflow.Store, error) {
	const op = "controller.(Controller).newSamlLogin"
	methods, err := samlstore.NewRepository(ctx, dbase, dbase)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	state, err := samlflow.NewStore(ctx, dbase)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	login, err := samllogin.New(ctx, methods, state)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	tokens, err := c.AuthTokenRepoFn()
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	users, err := c.IamRepoFn()
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	h, err := samlhttp.New(ctx, login, methods, tokens, users, c.kms)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	return h, state, nil
}

type (
	samlPathKey  struct{}
	samlQueryKey struct{}
)

// hideSamlQuery takes the query off a SAML route before anything logs the
// request: it carries a sealed login value. apiWithSaml puts it back.
func hideSamlQuery(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if samlhttp.IsRoute(r.URL.Path) && r.URL.RawQuery != "" {
			r = r.Clone(context.WithValue(r.Context(), samlQueryKey{}, r.URL.RawQuery))
			r.URL.RawQuery = ""
		}
		h.ServeHTTP(w, r)
	})
}

// apiWithSaml serves the API, and the SAML browser routes under the same rate
// limits as the authenticate action.
func (c *Controller) apiWithSaml(api http.Handler) http.Handler {
	limited := ratelimit.Handler(c.baseContext, c.getRateLimiter, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path, ok := r.Context().Value(samlPathKey{}).(string); ok {
			r = r.Clone(r.Context())
			r.URL.Path = path
			if query, ok := r.Context().Value(samlQueryKey{}).(string); ok {
				r.URL.RawQuery = query
			}
			c.samlLogin.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path := r.URL.Path; samlhttp.IsRoute(path) {
			// The limiter knows the authenticate action, not its steps.
			r = r.Clone(context.WithValue(r.Context(), samlPathKey{}, path))
			r.URL.Path = samlhttp.LimitPath(path)
		}
		limited.ServeHTTP(w, r)
	})
}
