// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rulesets"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
)

// Masking of response bodies, as set out in docs/rfc/data-masking.md. It fails
// closed: a response that can not be scanned as it is sent is refused, and an
// error in the middle of one discards what is held and breaks the connection.

// maskingAuditWindow is the aggregation window of the counts-only audit events.
const maskingAuditWindow = 10 * time.Second

var errMask = errors.New("http proxy: the response could not be masked")

var (
	emitterMu sync.RWMutex
	emitter   masking.Emitter
)

// InstallMaskingEmitter installs the emitter of the counts-only masking audit
// events. Without one, sessions with masking rules are refused.
func InstallMaskingEmitter(em masking.Emitter) {
	emitterMu.Lock()
	defer emitterMu.Unlock()
	emitter = em
}

func installedEmitter() masking.Emitter {
	emitterMu.RLock()
	defer emitterMu.RUnlock()
	return emitter
}

// Masking is what one connection needs to mask what the application sends.
type Masking struct {
	// Policy holds the rules of the session.
	Policy *masking.Policy
	// PrincipalID is the user of the session, for the audit events.
	PrincipalID string
	// Emitter publishes the audit events. It is required.
	Emitter masking.Emitter
}

// maskingFromRuleSets builds the masking of a session from the rule sets the
// controller delivered. It refuses any set but a masking one, and a set it can
// not verify. Errors carry no rule text.
func maskingFromRuleSets(ctx context.Context, sets *services.SessionRuleSets, targetId, principalId string) (*Masking, error) {
	refused := errors.New("http proxy: the session rule sets were refused")
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() != services.SessionRuleSet_KIND_MASKING {
			return nil, errors.New("http proxy: the session requires rule sets that the http proxy can not enforce")
		}
	}
	var rules []masking.Rule
	decode := func(_ services.SessionRuleSet_Kind, compiled []byte) (string, error) {
		r, err := masking.DecodeRules(compiled, masking.DefaultLimits())
		if err != nil {
			return "", refused
		}
		rules = r
		return masking.HashRules(r), nil
	}
	required := map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_MASKING: true}
	if _, err := rulesets.Verify(ctx, sets, required, decode); err != nil {
		return nil, refused
	}
	in := masking.PolicyInput{
		Session: masking.SessionInfo{TargetID: targetId, PrincipalIDs: []string{principalId}},
	}
	facts := rulesets.SessionFacts{TargetID: targetId, PrincipalIDs: in.Session.PrincipalIDs}
	for _, r := range rules {
		sel := r.AppliesTo
		if r.Enabled && rulesets.SelectorsUndecidable(sel.AllTargets, sel.TargetIDs, sel.ScopeIDs, sel.RoleIDs, sel.PrincipalIDs, facts) {
			return nil, refused
		}
		in.Rules = append(in.Rules, masking.PolicyRule{Rule: r, Origin: masking.OriginParent})
	}
	policy, err := masking.EffectivePolicy(in)
	if err != nil {
		return nil, refused
	}
	em := installedEmitter()
	if em == nil || principalId == "" {
		return nil, errors.New("http proxy: masking can not be audited")
	}
	return &Masking{Policy: policy, PrincipalID: principalId, Emitter: em}, nil
}

// maskRequest asks the application for a whole, uncompressed body. A client
// could otherwise fetch a value in pieces that no rule matches.
func maskRequest(h http.Header) {
	h.Set("Accept-Encoding", "identity")
	for _, name := range []string{"Range", "If-Range", "A-Im", "Te"} {
		h.Del(name)
	}
}

// scannableCharsets are the charsets in which ASCII text is written as ASCII
// bytes, which is what the rules match. Every other name is refused, so that an
// alias of another encoding can not pass.
var scannableCharsets = func() map[string]bool {
	m := map[string]bool{"utf-8": true, "utf8": true, "us-ascii": true, "ascii": true, "latin1": true}
	for i := 1; i <= 16; i++ {
		m["iso-8859-"+strconv.Itoa(i)] = true
	}
	for i := 1250; i <= 1258; i++ {
		m["windows-"+strconv.Itoa(i)] = true
	}
	return m
}()

// scannableType reports whether a body of this Content-Type can be scanned. A
// value that can not be parsed is not, since a client may still read a charset
// from it.
func scannableType(v string) bool {
	if strings.TrimSpace(v) == "" {
		return true
	}
	// An extended parameter would replace the plain one here, but not in a
	// browser.
	if strings.Contains(v, "*=") {
		return false
	}
	_, params, err := mime.ParseMediaType(v)
	if err != nil {
		return false
	}
	charset, ok := params["charset"]
	return !ok || scannableCharsets[strings.ToLower(charset)]
}

// masker masks the responses of one connection.
type masker struct {
	ctx    context.Context
	policy *masking.Policy
	audit  *masking.Aggregator
	failed atomic.Bool
}

func newMasker(ctx context.Context, sessionId string, m *Masking) (*masker, error) {
	audit, err := masking.NewAggregator(sessionId, m.PrincipalID, maskingAuditWindow, m.Emitter, nil)
	if err != nil {
		return nil, errMask
	}
	return &masker{ctx: context.WithoutCancel(ctx), policy: m.Policy, audit: audit}, nil
}

// flush emits the pending counts. A failure is sticky.
func (m *masker) flush() error {
	if err := m.audit.Flush(m.ctx); err != nil {
		m.failed.Store(true)
	}
	if m.failed.Load() {
		return errMask
	}
	return nil
}

// response checks that resp can be masked, removes what describes the unmasked
// body and replaces the body with its masked form.
func (m *masker) response(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusSwitchingProtocols, http.StatusPartialContent, http.StatusIMUsed:
		return errMask
	}
	for _, v := range resp.Header.Values("Content-Encoding") {
		if v = strings.TrimSpace(v); v != "" && !strings.EqualFold(v, "identity") {
			return errMask
		}
	}
	for _, v := range resp.Header.Values("Content-Type") {
		if !scannableType(v) {
			return errMask
		}
	}
	if m.failed.Load() {
		return errMask
	}
	body := &maskedBody{m: m, resp: resp, closer: resp.Body, src: bufio.NewReader(resp.Body), buf: make([]byte, 32<<10)}
	red, err := m.policy.NewRedactor(&body.out, masking.WithOnRedact(func(detector string, n int) {
		if err := m.audit.Add(m.ctx, m.policy.RuleSetHash(), detector, n); err != nil {
			m.failed.Store(true)
		}
	}))
	if err != nil {
		return errMask
	}
	body.red = red
	// Lengths and digests of the unmasked body tell something about it.
	for _, name := range []string{"Content-Length", "Accept-Ranges", "Etag", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest", "Trailer"} {
		resp.Header.Del(name)
	}
	resp.ContentLength = -1
	resp.Trailer = nil
	resp.Body = body
	return nil
}

// maskedBody returns bytes of the application's body only after the redactor
// has scanned them.
type maskedBody struct {
	m      *masker
	resp   *http.Response
	closer io.Closer
	src    *bufio.Reader

	red     *masking.Redactor
	out     bytes.Buffer
	buf     []byte
	started bool
	err     error
}

// byteOrderMarks are those of the UTF-16 and UTF-32 encodings, in which no
// rule would match.
var byteOrderMarks = [][]byte{{0xff, 0xfe}, {0xfe, 0xff}, {0, 0, 0xfe, 0xff}}

func (b *maskedBody) Read(p []byte) (int, error) {
	if !b.started {
		b.started = true
		head, _ := b.src.Peek(4)
		for _, mark := range byteOrderMarks {
			if bytes.HasPrefix(head, mark) {
				b.discard(errMask)
				break
			}
		}
	}
	for b.out.Len() == 0 && b.err == nil {
		b.fill()
	}
	if b.out.Len() > 0 {
		return b.out.Read(p)
	}
	return 0, b.err
}

// fill passes one read of the source through the redactor.
func (b *maskedBody) fill() {
	n, rerr := b.src.Read(b.buf)
	// Trailers would carry text past the redactor. The transport sets them
	// while the body is read.
	b.resp.Trailer = nil
	if n > 0 {
		_, err := b.red.Write(b.buf[:n])
		clear(b.buf[:n])
		if err != nil || b.m.failed.Load() {
			b.discard(errMask)
			return
		}
	}
	switch {
	case rerr == io.EOF:
		if b.red.Close() != nil || b.m.flush() != nil {
			b.discard(errMask)
			return
		}
		b.err = io.EOF
	case rerr != nil:
		b.discard(rerr)
	}
}

// discard wipes what is held, so that none of it is delivered.
func (b *maskedBody) discard(err error) {
	b.err = err
	// Close writes what is held to out, which is wiped next.
	_ = b.red.Close()
	clear(b.out.Bytes())
	b.out.Reset()
}

func (b *maskedBody) Close() error {
	if b.err == nil {
		b.discard(errMask)
	}
	_ = b.m.flush()
	return b.closer.Close()
}
