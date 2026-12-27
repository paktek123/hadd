// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package httpsink is the HTTPS transport for event sinks: Splunk HEC and a
// generic JSON webhook. It implements sinkqueue.Sender over entries that are
// JSON documents. Nothing in the event system selects it yet: there is no sink
// type or HCL option, so no configuration can turn it on.
//
// Security properties: https only, no userinfo, TLS 1.2 minimum with no option
// to skip verification, no redirects, no proxy from the environment, the
// netguard dialer (loopback, private, link-local and metadata addresses are
// refused unless explicitly allow-listed), a bounded response read, and errors
// that never carry the URL, token, entries or response body.
//
// Splunk HEC format (Format "hec"): the request body is the concatenation of
// one {"event":<entry>} object per entry, sent with
// "Authorization: Splunk <token>". Generic format (Format "json"): the body is
// a JSON array of the entries, sent with "Authorization: Bearer <token>".
// Datadog format (Format "datadog"): the JSON array of the generic format, sent
// with the API key in "DD-API-KEY", in requests within the limits of the
// Datadog logs intake (5 MB and 1000 entries).
package httpsink

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/paktek123/hadd/internal/netguard"

	"github.com/paktek123/hadd/internal/event/sinkqueue"
)

// Format selects the request body format.
type Format string

// Formats.
const (
	FormatHEC     Format = "hec"
	FormatJSON    Format = "json"
	FormatDatadog Format = "datadog"
)

// Limits and defaults.
const (
	DefaultTimeout   = 10 * time.Second
	MaxTimeout       = 60 * time.Second
	MinTokenLen      = 8
	MaxBodyBytes     = 8 << 20
	maxResponseBytes = 4 << 10

	// Limits of one request to the Datadog logs intake.
	DatadogMaxBodyBytes = 5_000_000
	DatadogMaxEntries   = 1000
)

// Errors. They never carry entry contents, the URL, the token or the body.
var (
	ErrInvalidConfig = errors.New("httpsink: invalid configuration")
	ErrDelivery      = errors.New("httpsink: delivery failed")
)

// Config configures a Sender.
type Config struct {
	Format Format
	// URL must be https without userinfo or fragment.
	URL string
	// Token is the resolved HEC token or bearer token (at least MinTokenLen
	// bytes). It is never printed.
	Token []byte
	// Timeout bounds one request; zero selects DefaultTimeout.
	Timeout time.Duration
	// RootCAs verifies the collector; nil uses the system roots.
	RootCAs *x509.CertPool
	// Resolver resolves the collector host; nil uses the system resolver.
	Resolver netguard.Resolver
	// AllowedCIDRs is the explicit opt-in allowlist of the guarded dialer.
	AllowedCIDRs []netip.Prefix
}

// Sender delivers batches of JSON entries over HTTPS.
type Sender struct {
	format Format
	url    string
	token  []byte
	client *http.Client
}

// String and GoString never print the URL or token.
func (*Sender) String() string   { return "httpsink.Sender{redacted}" }
func (*Sender) GoString() string { return "httpsink.Sender{redacted}" }

// New validates cfg.
func New(cfg Config) (*Sender, error) {
	switch cfg.Format {
	case FormatHEC, FormatJSON, FormatDatadog:
	default:
		return nil, fmt.Errorf("%w: unknown format", ErrInvalidConfig)
	}
	u, err := url.Parse(cfg.URL)
	switch {
	case err != nil || u == nil:
		return nil, fmt.Errorf("%w: url", ErrInvalidConfig)
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w: url must use https", ErrInvalidConfig)
	case u.Hostname() == "", u.User != nil, u.Fragment != "", u.Opaque != "":
		return nil, fmt.Errorf("%w: url", ErrInvalidConfig)
	}
	if len(cfg.Token) < MinTokenLen {
		return nil, fmt.Errorf("%w: token too short", ErrInvalidConfig)
	}
	for _, c := range cfg.Token {
		if c < 0x21 || c > 0x7e {
			return nil, fmt.Errorf("%w: token has invalid characters", ErrInvalidConfig)
		}
	}
	timeout := cfg.Timeout
	switch {
	case timeout < 0 || timeout > MaxTimeout:
		return nil, fmt.Errorf("%w: timeout", ErrInvalidConfig)
	case timeout == 0:
		timeout = DefaultTimeout
	}
	for _, p := range cfg.AllowedCIDRs {
		// A wildcard prefix would switch the egress guard off.
		if !p.IsValid() || p.Bits() == 0 {
			return nil, fmt.Errorf("%w: allowed cidr", ErrInvalidConfig)
		}
	}
	var res netguard.Resolver = net.DefaultResolver
	if cfg.Resolver != nil {
		res = cfg.Resolver
	}
	d := &netguard.Dialer{Resolver: res, Allow: append([]netip.Prefix(nil), cfg.AllowedCIDRs...), Timeout: timeout}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &Sender{
		format: cfg.Format,
		url:    u.String(),
		token:  append([]byte(nil), cfg.Token...),
		client: &http.Client{
			Transport:     tr,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// frameOverhead bounds the bytes framing adds around one entry, including
// the closing bracket of a JSON array.
const frameOverhead = len(`{"time":253402300799.999,"event":}`)

// split groups the sendable entries into batches whose request bodies fit in
// the limits of the format. skipped counts the entries that can never be sent: not valid
// JSON, or too large on their own.
func split(f Format, batch [][]byte) (groups [][][]byte, skipped int) {
	maxBody, maxEntries := MaxBodyBytes, 0
	if f == FormatDatadog {
		maxBody, maxEntries = DatadogMaxBodyBytes, DatadogMaxEntries
	}
	var group [][]byte
	size := 0
	for _, e := range batch {
		if len(e) > maxBody-frameOverhead || !json.Valid(e) {
			skipped++
			continue
		}
		if len(group) > 0 && (size+len(e)+frameOverhead > maxBody || len(group) == maxEntries) {
			groups = append(groups, group)
			group, size = nil, 0
		}
		group = append(group, e)
		size += len(e) + frameOverhead
	}
	if len(group) > 0 {
		groups = append(groups, group)
	}
	return groups, skipped
}

// eventTime reads the RFC 3339 "time" of an entry. Times outside the years the
// HEC field and frameOverhead allow for are ignored.
func eventTime(entry []byte) (time.Time, bool) {
	var meta struct {
		Time string `json:"time"`
	}
	if json.Unmarshal(entry, &meta) != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, meta.Time)
	if err != nil || t.Unix() < 0 || t.Year() > 9999 {
		return time.Time{}, false
	}
	return t, true
}

// body builds the request body for one group returned by split.
func (s *Sender) body(batch [][]byte) []byte {
	var buf bytes.Buffer
	array := s.format != FormatHEC
	if array {
		buf.WriteByte('[')
	}
	for i, e := range batch {
		switch s.format {
		case FormatHEC:
			buf.WriteByte('{')
			if t, ok := eventTime(e); ok {
				fmt.Fprintf(&buf, `"time":%d.%03d,`, t.Unix(), t.Nanosecond()/int(time.Millisecond))
			}
			buf.WriteString(`"event":`)
			buf.Write(e)
			buf.WriteByte('}')
		default:
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(e)
		}
	}
	if array {
		buf.WriteByte(']')
	}
	return buf.Bytes()
}

// Send implements sinkqueue.Sender. It succeeds only on a 2xx response; any
// other outcome (including a redirect) is an error so the batcher retries or
// enforces the delivery guarantee. A batch too large for one request is sent
// in several.
func (s *Sender) Send(ctx context.Context, batch [][]byte) error {
	groups, skipped := split(s.format, batch)
	var refused error
	for _, group := range groups {
		if err := s.post(ctx, s.body(group)); err != nil {
			if !errors.Is(err, sinkqueue.ErrPermanent) {
				return err
			}
			// The collector will never take this request; still send the rest.
			refused = err
		}
	}
	if refused != nil {
		return refused
	}
	if skipped > 0 {
		// Everything else was delivered; retrying cannot send these.
		return fmt.Errorf("%w: %w: %d entries are not valid json or too large", ErrDelivery, sinkqueue.ErrPermanent, skipped)
	}
	return nil
}

// post sends one request body.
func (s *Sender) post(ctx context.Context, b []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b))
	if err != nil {
		return ErrDelivery
	}
	req.Header.Set("Content-Type", "application/json")
	switch s.format {
	case FormatHEC:
		req.Header.Set("Authorization", "Splunk "+string(s.token))
	case FormatDatadog:
		req.Header.Set("DD-API-KEY", string(s.token))
	default:
		req.Header.Set("Authorization", "Bearer "+string(s.token))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return ErrDelivery
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// A 4xx reply other than 408 and 429 is a client error that a retry
		// cannot fix, such as a rejected token (the otlp sink does the same).
		if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
			resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
			return fmt.Errorf("%w: status %d: %w", ErrDelivery, resp.StatusCode, sinkqueue.ErrPermanent)
		}
		return fmt.Errorf("%w: status %d", ErrDelivery, resp.StatusCode)
	}
	return nil
}
