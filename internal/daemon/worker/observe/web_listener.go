// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/session/observation"
)

const (
	// maxWebConns and maxWebConnsPerAddress limit the connections to the
	// browser listener that have not yet asked for a session. Those that have
	// are limited by the handler until they are attached.
	maxWebConns           = 128
	maxWebConnsPerAddress = 16
	// webRequestWait is how long a client has to shake hands and send its
	// request.
	webRequestWait = 10 * time.Second
	maxWebHeaders  = 16 << 10
)

// WebConfig is what the listener for browser observers needs. Every field is
// required.
type WebConfig struct {
	// ListenAddress is where to listen.
	ListenAddress string
	// PublicAddress is the host and port that browsers use.
	PublicAddress string
	// TLSCertFile and TLSKeyFile hold a certificate that browsers trust.
	TLSCertFile string
	TLSKeyFile  string
	// AllowedOrigins are the web origins a request may come from.
	AllowedOrigins []string
}

// WebListener is the listener of a worker for browser observers. It serves
// observers only and proxies nothing.
type WebListener struct {
	config WebConfig
	server *http.Server

	mu      sync.Mutex
	started bool
}

// NewWebListener checks cfg and returns a listener that serves handler, which
// must be made by WebHandler with cfg.AllowedOrigins. It does not listen yet.
func NewWebListener(cfg WebConfig, handler http.Handler) (*WebListener, error) {
	switch {
	case handler == nil:
		return nil, errors.New("observe: browser_observer: no handler")
	case cfg.ListenAddress == "":
		return nil, errors.New("observe: browser_observer: listen_address is required")
	case !observation.ValidWebAddress(cfg.PublicAddress):
		return nil, errors.New("observe: browser_observer: public_address must be the host and port that browsers use")
	case cfg.TLSCertFile == "" || cfg.TLSKeyFile == "":
		return nil, errors.New("observe: browser_observer: tls_cert_file and tls_key_file are required")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, errors.New("observe: browser_observer: the TLS certificate and key could not be loaded")
	}
	s := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: webRequestWait,
		ReadTimeout:       webRequestWait,
		WriteTimeout:      webRequestWait,
		MaxHeaderBytes:    maxWebHeaders,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			// A websocket is taken over from HTTP/1.1.
			NextProtos: []string{"http/1.1"},
		},
		// Keeps HTTP/2 off.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	// A connection makes one request.
	s.SetKeepAlivesEnabled(false)
	return &WebListener{config: cfg, server: s}, nil
}

// PublicAddress is the address that browsers use, once the listener has
// started, and empty before that.
func (l *WebListener) PublicAddress() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.started {
		return ""
	}
	return l.config.PublicAddress
}

// Start listens and serves until Close.
func (l *WebListener) Start(errorLog *log.Logger) error {
	l.server.ErrorLog = errorLog
	ln, err := net.Listen("tcp", l.config.ListenAddress)
	if err != nil {
		return err
	}
	l.serve(ln)
	return nil
}

func (l *WebListener) serve(ln net.Listener) {
	limited := &limitedListener{Listener: ln, open: map[string]int{}}
	l.server.ConnState = func(c net.Conn, state http.ConnState) {
		// A hijacked connection is a websocket, which the handler limits.
		if state != http.StateHijacked && state != http.StateClosed {
			return
		}
		if t, ok := c.(*tls.Conn); ok {
			c = t.NetConn()
		}
		if lc, ok := c.(*limitedConn); ok {
			lc.release()
		}
	}
	l.mu.Lock()
	l.started = true
	l.mu.Unlock()
	go func() { _ = l.server.ServeTLS(limited, "", "") }()
}

// Close stops listening. Observers that are attached end with the connections
// they watch.
func (l *WebListener) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	l.started = false
	l.mu.Unlock()
	return l.server.Close()
}

// limitedListener closes a new connection that is over a limit.
type limitedListener struct {
	net.Listener

	mu    sync.Mutex
	open  map[string]int
	total int
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr := c.RemoteAddr().String()
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
		l.mu.Lock()
		if l.total >= maxWebConns || l.open[addr] >= maxWebConnsPerAddress {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open[addr]++
		l.total++
		l.mu.Unlock()
		return &limitedConn{Conn: c, release: sync.OnceFunc(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.open[addr]--; l.open[addr] == 0 {
				delete(l.open, addr)
			}
		})}, nil
	}
}

type limitedConn struct {
	net.Conn
	release func()
}
