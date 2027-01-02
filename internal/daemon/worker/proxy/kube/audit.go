// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/event"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// Every request of a session with an injected credential is audited
// (docs/rfc/kubernetes-recording.md). There is no setting to turn it off. A
// record holds no header, body, query value or command.
const (
	auditOp = event.Op("kube.writeAudit")
	// auditOperation names the events in the request of an audit event.
	auditOperation = "kubernetes-request"

	stageRequest  = "request"
	stageResponse = "response"

	// maxAuditField is the most kept of one part of a request path, in bytes.
	maxAuditField = 512
)

var (
	errAuditDisabled = errors.New("kube: audit events are disabled, and injected sessions need them")
	errAuditWrite    = errors.New("kube: cannot write the audit event")
	errAuditStopped  = errors.New("kube: the session has ended because an audit event could not be written")
)

// auditRecord is what is audited about one request.
type auditRecord struct {
	SessionId     string
	ConnectionId  string
	RequestId     string
	Stage         string
	Verb          string
	ApiGroup      string
	ApiVersion    string
	Resource      string
	Subresource   string
	Namespace     string
	Name          string
	PathPrefix    string
	Status        int
	RequestBytes  int64
	ResponseBytes int64
}

// checkAudit returns an error when an injected session must not start.
func checkAudit(ctx context.Context) error {
	var e *event.Eventer
	if ctx != nil {
		e, _ = event.EventerFromContext(ctx)
	}
	if e == nil {
		e = event.SysEventer()
	}
	switch {
	case e == nil:
		return errAuditWrite
	case !e.AuditEnabled():
		return errAuditDisabled
	}
	return nil
}

// writeAudit writes r as an audit event of its own, flushed at once. It fails
// when audit events are disabled, since WriteAudit would succeed without
// writing.
func writeAudit(ctx context.Context, r auditRecord) error {
	if err := checkAudit(ctx); err != nil {
		return err
	}
	id, err := event.NewId(event.IdPrefix)
	if err != nil {
		return errAuditWrite
	}
	if err := event.WriteAudit(ctx, auditOp,
		event.WithId(id),
		event.WithRequestInfo(&event.RequestInfo{EventId: id}),
		event.WithFlush(),
		event.WithRequest(&event.Request{
			Operation: auditOperation,
			Details: &services.KubernetesRequestAudit{
				SessionId:     r.SessionId,
				ConnectionId:  r.ConnectionId,
				RequestId:     r.RequestId,
				Stage:         r.Stage,
				Verb:          r.Verb,
				ApiGroup:      r.ApiGroup,
				ApiVersion:    r.ApiVersion,
				Resource:      r.Resource,
				Subresource:   r.Subresource,
				Namespace:     r.Namespace,
				Name:          r.Name,
				PathPrefix:    r.PathPrefix,
				Status:        int32(r.Status),
				RequestBytes:  r.RequestBytes,
				ResponseBytes: r.ResponseBytes,
			},
		}),
	); err != nil {
		return errAuditWrite
	}
	return nil
}

// stopped holds, by session id, a context that is cancelled when an audit
// event of the session could not be written, so that every connection of the
// session ends and no later one is served. An entry is dropped once the
// session has expired.
var stopped sync.Map

type stopper struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func sessionStopper(sessionId string, expiration time.Time) stopper {
	if s, ok := stopped.Load(sessionId); ok {
		return s.(stopper)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s, loaded := stopped.LoadOrStore(sessionId, stopper{ctx: ctx, cancel: cancel})
	if loaded {
		cancel()
	} else {
		time.AfterFunc(time.Until(expiration), func() { stopped.Delete(sessionId) })
	}
	return s.(stopper)
}

// field makes a part of a request path safe to record. The audit event is a
// protobuf message, which takes valid UTF-8 only.
func field(s string) string {
	if len(s) > maxAuditField {
		s = s[:maxAuditField]
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// describe returns what is known of r before it is forwarded: the verb and the
// resource, derived from the method and the path as the API server does.
func describe(r *http.Request) auditRecord {
	res, isResource, err := classify(r)
	out := auditRecord{Verb: field(strings.ToLower(r.Method))}
	if err != nil || !isResource {
		first, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		out.PathPrefix = "/" + field(url.PathEscape(first))
		return out
	}
	out.ApiGroup = field(res.group)
	out.ApiVersion = field(res.version)
	out.Resource = field(res.resource)
	out.Subresource = field(res.subresource)
	out.Namespace = field(res.namespace)
	out.Name = field(res.name)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		out.Verb = "get"
		if res.name == "" {
			out.Verb = "list"
		}
		// The API server takes any value but "false" and "0" as true.
		if w, ok := r.URL.Query()["watch"]; ok && res.name == "" && len(w) > 0 &&
			!strings.EqualFold(w[0], "false") && w[0] != "0" {
			out.Verb = "watch"
		}
		if strings.Contains(r.URL.Path, "/"+res.version+"/watch/") {
			out.Verb = "watch"
		}
	case http.MethodPost:
		out.Verb = "create"
	case http.MethodPut:
		out.Verb = "update"
	case http.MethodPatch:
		out.Verb = "patch"
	case http.MethodDelete:
		out.Verb = "delete"
		if res.name == "" {
			out.Verb = "deletecollection"
		}
	}
	return out
}

// handle checks, audits and forwards one request. A change or an upgraded
// stream is recorded before it is forwarded and again with its result; a read
// once, before its response is passed on. When a record cannot be written,
// every connection of the session is closed.
func (i *injector) handle(ctx context.Context, cancel context.CancelFunc, rp *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request) {
	stop := sessionStopper(i.cfg.SessionId, i.cfg.Expiration)
	fail := func() {
		stop.cancel()
		cancel()
	}
	if stop.ctx.Err() != nil {
		panic(http.ErrAbortHandler)
	}
	rec := describe(r)
	rec.SessionId, rec.ConnectionId = i.cfg.SessionId, i.cfg.ConnectionId
	var err error
	if rec.RequestId, err = event.NewId(event.IdPrefix); err != nil {
		fail()
		panic(http.ErrAbortHandler)
	}
	write := func(rec auditRecord) bool {
		// The record is written also when the session is ending.
		if err := i.cfg.Audit(context.WithoutCancel(ctx), rec); err != nil {
			fail()
			return false
		}
		return true
	}

	if refusal := check(r); refusal != nil {
		rec.Stage, rec.Status = stageResponse, http.StatusForbidden
		if !write(rec) {
			panic(http.ErrAbortHandler)
		}
		writeStatus(w, http.StatusForbidden, "hadd: "+refusal.Error())
		return
	}

	read := len(r.Header.Values("Upgrade")) == 0 &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions)
	if !read {
		before := rec
		before.Stage, before.RequestBytes, before.ResponseBytes = stageRequest, r.ContentLength, -1
		if !write(before) {
			panic(http.ErrAbortHandler)
		}
	}
	rec.Stage = stageResponse

	body := &countingBody{ReadCloser: r.Body}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = body
	}
	res := &response{ResponseWriter: w}
	logged := false
	// logRead records a read before anything of its response is passed on.
	logRead := func(status int, length int64) bool {
		if !read || logged {
			return true
		}
		logged = true
		out := rec
		out.Status, out.RequestBytes, out.ResponseBytes = status, r.ContentLength, length
		return write(out)
	}
	proxy := *rp
	proxy.ModifyResponse = func(answer *http.Response) error {
		res.upstream = answer.StatusCode
		if !logRead(answer.StatusCode, answer.ContentLength) {
			return errAuditWrite
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		if !logRead(http.StatusBadGateway, -1) || stop.ctx.Err() != nil {
			panic(http.ErrAbortHandler)
		}
		rp.ErrorHandler(w, req, err)
	}
	// Deferred, because ReverseProxy panics when a copy breaks off.
	defer func() {
		if read {
			return
		}
		out := rec
		out.Status = res.status
		if res.upstream == http.StatusSwitchingProtocols {
			out.Status = res.upstream
		}
		if out.Status == 0 {
			out.Status = http.StatusBadGateway
		}
		out.RequestBytes = body.n.Load() + res.upgradedIn.Load()
		out.ResponseBytes = res.written.Load()
		write(out)
	}()
	proxy.ServeHTTP(res, r)
}

type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

// response records the status and the number of bytes sent to the client.
type response struct {
	http.ResponseWriter
	status     int
	upstream   int
	written    atomic.Int64
	upgradedIn atomic.Int64
}

func (w *response) WriteHeader(status int) {
	// Informational responses come before the real one.
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *response) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.written.Add(int64(n))
	return n, err
}

// Unwrap lets http.ResponseController flush streamed responses.
func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack is used by ReverseProxy to switch protocols.
func (w *response) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &upgradedConn{Conn: conn, w: w}, brw, nil
}

type upgradedConn struct {
	net.Conn
	w *response
}

func (c *upgradedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.w.upgradedIn.Add(int64(n))
	return n, err
}

func (c *upgradedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.w.written.Add(int64(n))
	return n, err
}
