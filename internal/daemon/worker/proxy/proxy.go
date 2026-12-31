// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package proxy

import (
	"context"
	"errors"
	"net"
	"sync"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

var (
	TcpHandlerName = "tcp"

	// SshHandlerName is the name the ssh proxy handler registers under. Which
	// handler runs a session is decided by the selection package.
	SshHandlerName = "ssh"

	// KubernetesHandlerName is the name the kubernetes proxy handler registers
	// under.
	KubernetesHandlerName = "kubernetes"

	// KubernetesInjectedHandlerName is the name of the handler of kubernetes
	// sessions with an injected credential.
	KubernetesInjectedHandlerName = "kubernetes-injected"

	// HttpHandlerName is the name the http reverse proxy handler registers
	// under.
	HttpHandlerName = "http"

	// PostgresHandlerName, MysqlHandlerName and MongodbHandlerName are the names the database
	// proxy handlers register under.
	PostgresHandlerName = "postgres"
	MysqlHandlerName    = "mysql"
	MongodbHandlerName  = "mongodb"
	RedisHandlerName    = "redis"
	MssqlHandlerName    = "mssql"

	// RdpHandlerName is the name the handler of rdp sessions with an injected
	// credential registers under. An rdp session without one is relayed by the
	// tcp handler.
	RdpHandlerName = "rdp"

	// handlers is the map of registered handlers
	handlers *sync.Map = new(sync.Map)

	// ErrUnknownProtocol specifies the provided protocol has no registered handler
	ErrUnknownProtocol = errors.New("proxy: handler not found for protocol")

	// ErrProtocolAlreadyRegistered specifies the provided protocol has already been registered
	ErrProtocolAlreadyRegistered = errors.New("proxy: protocol already registered")
)

// RecordingManager allows a handler for a protocol that supports recording.
type RecordingManager any

// DecryptFn decrypts the provided bytes into a proto.Message
type DecryptFn func(ctx context.Context, from []byte, to proto.Message) error

// ProxyConnFn is called after the call to ConnectConnection on the cluster.
// ProxyConnFn blocks until the specific request that is being proxied is finished
type ProxyConnFn func()

// Handler is the type that all proxies need to implement to be called by the worker
// when a new client connection is created.  If there is an error ProxyConnFn must
// be nil. If there is no error ProxyConnFn must be set.  When Handler has
// returned, it is expected that the initial connection to the endpoint has been
// established.
type Handler func(controlCtx context.Context, dataCtx context.Context, df DecryptFn, c net.Conn, pd *ProxyDialer, connId string, pb *anypb.Any, rm RecordingManager, opt ...Option) (ProxyConnFn, error)

func RegisterHandler(protocol string, handler Handler) error {
	_, loaded := handlers.LoadOrStore(protocol, handler)
	if loaded {
		return ErrProtocolAlreadyRegistered
	}
	return nil
}

// LookupHandler returns the handler registered under name, or
// ErrUnknownProtocol if there is none.
func LookupHandler(name string) (Handler, error) {
	handler, ok := handlers.Load(name)
	if !ok {
		return nil, ErrUnknownProtocol
	}
	return handler.(Handler), nil
}
