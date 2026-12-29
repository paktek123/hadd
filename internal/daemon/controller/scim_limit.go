// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-rate"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/ratelimit"
	"github.com/paktek123/hadd/internal/scim/scimresponse"
)

// The limits of SCIM requests. They are apart from api_rate_limit, which is
// about the actions of the API.
const (
	// Requests without an active token, per client address and in total.
	scimIpRequestLimit    = 600
	scimTotalRequestLimit = 3000
	// Requests with an active token, per token.
	scimTokenRequestLimit = 3000

	scimLimitPeriod = 30 * time.Second
	scimLimitQuotas = 10_000
	scimLimitName   = "scim"
	// scimTokenRefresh is how old the list of active tokens may get.
	scimTokenRefresh = 10 * time.Second
	// After a failed read the list is read again this soon.
	scimTokenRetry = time.Second
	// scimTokenReadTimeout bounds one read of the list.
	scimTokenReadTimeout = 5 * time.Second
)

// scimRateLimit limits SCIM requests before they are authenticated. Requests
// with an active token have their own limit, so that requests without one
// cannot use it up and hold back provisioning or deactivation.
type scimRateLimit struct {
	// Two limiters, so that many client addresses cannot fill the store that
	// holds the limits of the tokens.
	others, tokens ratelimit.Limiter
	digests        func(context.Context) ([][]byte, error)
	now            func() time.Time

	mu     sync.Mutex
	active map[[sha256.Size]byte]bool
	// next is when the list is to be read again.
	next time.Time
}

// newScimRateLimit returns the limits. digests lists the digests of the active
// tokens.
func newScimRateLimit(digests func(context.Context) ([][]byte, error), disabled bool) (*scimRateLimit, error) {
	s := &scimRateLimit{others: rate.NopLimiter, tokens: rate.NopLimiter, digests: digests, now: time.Now}
	if disabled {
		return s, nil
	}
	limit := func(per rate.LimitPer, max uint64) rate.Limit {
		if max == 0 {
			return &rate.Unlimited{Resource: scimLimitName, Action: scimLimitName, Per: per}
		}
		return &rate.Limited{Resource: scimLimitName, Action: scimLimitName, Per: per, MaxRequests: max, Period: scimLimitPeriod}
	}
	var err error
	s.others, err = rate.NewLimiter([]rate.Limit{
		limit(rate.LimitPerTotal, scimTotalRequestLimit),
		limit(rate.LimitPerIPAddress, scimIpRequestLimit),
		limit(rate.LimitPerAuthToken, 0),
	}, scimLimitQuotas)
	if err != nil {
		return nil, err
	}
	s.tokens, err = rate.NewLimiter([]rate.Limit{
		limit(rate.LimitPerTotal, 0),
		limit(rate.LimitPerIPAddress, 0),
		limit(rate.LimitPerAuthToken, scimTokenRequestLimit),
	}, scimLimitQuotas)
	if err != nil {
		return nil, errors.Join(err, s.others.Shutdown())
	}
	return s, nil
}

func (s *scimRateLimit) Shutdown() error {
	return errors.Join(s.others.Shutdown(), s.tokens.Shutdown())
}

// activeToken returns the digest of the request's token if it is one of an
// active token. The handler still authenticates the request.
func (s *scimRateLimit) activeToken(ctx context.Context, header string) (string, bool) {
	_, token, ok := strings.Cut(header, " ")
	if !ok || token == "" {
		return "", false
	}
	digest := sha256.Sum256([]byte(token))

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.now().Before(s.next) {
		s.load(ctx)
	}
	if !s.active[digest] {
		return "", false
	}
	return string(digest[:]), true
}

// load reads the list of active tokens. s.mu must be held.
func (s *scimRateLimit) load(ctx context.Context) {
	const op = "controller.(scimRateLimit).load"
	// The list serves every request, and no limit has applied yet to the one
	// that happens to read it, so that request must not be able to cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scimTokenReadTimeout)
	defer cancel()
	list, err := s.digests(ctx)
	if err != nil {
		// Keep the last list: the tokens in it are still authenticated.
		s.next = s.now().Add(scimTokenRetry)
		event.WriteError(ctx, op, err)
		return
	}
	s.next = s.now().Add(scimTokenRefresh)
	s.active = make(map[[sha256.Size]byte]bool, len(list))
	for _, d := range list {
		if len(d) == sha256.Size {
			s.active[[sha256.Size]byte(d)] = true
		}
	}
}

// limitScim limits SCIM requests before the handler authenticates them.
func limitScim(ctx context.Context, s *scimRateLimit, next http.Handler) http.Handler {
	const op = "controller.limitScim"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := event.RequestInfoFromContext(r.Context())
		if !ok || info == nil || info.ClientIp == "" {
			scimresponse.WriteError(w, http.StatusInternalServerError, "", "internal error")
			return
		}
		l, token := s.others, ""
		if digest, ok := s.activeToken(r.Context(), r.Header.Get("Authorization")); ok {
			l, token = s.tokens, digest
		}
		allowed, quota, err := l.Allow(scimLimitName, scimLimitName, info.ClientIp, token)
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
