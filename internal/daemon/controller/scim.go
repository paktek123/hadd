// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/hashicorp/go-rate"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/ratelimit"
	"github.com/paktek123/hadd/internal/scim/scimhttp"
	"github.com/paktek123/hadd/internal/scim/scimresponse"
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
	c.scimLimiter = rate.NopLimiter
	if !c.conf.RawConfig.Controller.ApiRateLimitDisable {
		if c.scimLimiter, err = newScimLimiter(); err != nil {
			return err
		}
	}
	c.scimHandler, c.scimURL = limitScim(ctx, c.scimLimiter, h), publicUrl
	return nil
}

// The limits of SCIM requests. They are apart from api_rate_limit, which is
// about the actions of the API.
const (
	scimIpRequestLimit    = 600
	scimTotalRequestLimit = 3000
	scimLimitPeriod       = 30 * time.Second
	scimLimitQuotas       = 10_000
	scimLimitName         = "scim"
)

func newScimLimiter() (ratelimit.Limiter, error) {
	limit := func(per rate.LimitPer, max uint64) rate.Limit {
		return &rate.Limited{Resource: scimLimitName, Action: scimLimitName, Per: per, MaxRequests: max, Period: scimLimitPeriod}
	}
	return rate.NewLimiter([]rate.Limit{
		limit(rate.LimitPerTotal, scimTotalRequestLimit),
		limit(rate.LimitPerIPAddress, scimIpRequestLimit),
		&rate.Unlimited{Resource: scimLimitName, Action: scimLimitName, Per: rate.LimitPerAuthToken},
	}, scimLimitQuotas)
}

// limitScim limits SCIM requests before their token is looked up, per client
// address and in total.
func limitScim(ctx context.Context, l ratelimit.Limiter, next http.Handler) http.Handler {
	const op = "controller.limitScim"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := event.RequestInfoFromContext(r.Context())
		if !ok || info == nil || info.ClientIp == "" {
			scimresponse.WriteError(w, http.StatusInternalServerError, "", "internal error")
			return
		}
		allowed, quota, err := l.Allow(scimLimitName, scimLimitName, info.ClientIp, "")
		var full *rate.ErrLimiterFull
		switch {
		case errors.As(err, &full):
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", math.Ceil(full.RetryIn.Seconds())))
			scimresponse.WriteError(w, http.StatusServiceUnavailable, "", "too many requests")
		case err != nil:
			event.WriteError(ctx, op, err)
			scimresponse.WriteError(w, http.StatusInternalServerError, "", "internal error")
		case !allowed:
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", math.Ceil(quota.ResetsIn().Seconds())))
			scimresponse.WriteError(w, http.StatusTooManyRequests, "", "too many requests")
		default:
			next.ServeHTTP(w, r)
		}
	})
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
