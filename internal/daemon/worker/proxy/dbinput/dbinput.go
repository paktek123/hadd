// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package dbinput reads the session input of the database protocol handlers
// (docs/rfc/database-targets.md).
package dbinput

import (
	"context"
	"crypto/x509"
	"net"
	"strconv"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionmask"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/errors"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/types/known/anypb"
)

// Input is a checked database session input. User and Password are secret.
type Input struct {
	SessionId    string
	ConnectionId string
	TargetId     string
	// Address is the host:port of the database server.
	Address string
	// ServerName and CAPEM verify the server.
	ServerName string
	CAPEM      []byte
	User       string
	Password   string
	Expiration time.Time
	// Mask masks what the server sends. The handler sets it when the session
	// has masking rules; Decode leaves it nil.
	Mask *sessionmask.Masker
}

// Decode reads and checks pb for the handler of protocol, which is
// queryaudit.Postgres, queryaudit.MySQL, queryaudit.Redis or queryaudit.MSSQL.
// connectionId is the connection
// being proxied. Anything missing or invalid is an error, so the handler
// refuses the session before any byte is relayed. No error holds the
// credential.
func Decode(ctx context.Context, df proxy.DecryptFn, pb *anypb.Any, protocol, connectionId string) (*Input, error) {
	const op = "dbinput.Decode"
	refuse := func(msg string) (*Input, error) {
		return nil, errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	switch {
	case protocol != queryaudit.Postgres && protocol != queryaudit.MySQL && protocol != queryaudit.MongoDB && protocol != queryaudit.Redis && protocol != queryaudit.MSSQL:
		return refuse("unknown protocol")
	case pb == nil:
		return refuse("missing session input")
	case df == nil:
		return refuse("credential cannot be decrypted on this worker")
	}
	in := &services.DatabaseSessionInput{}
	if err := pb.UnmarshalTo(in); err != nil {
		return refuse("session input is not a DatabaseSessionInput")
	}
	switch {
	case in.GetSessionId() == "":
		return refuse("session id is empty")
	case in.GetConnectionId() == "" || in.GetConnectionId() != connectionId:
		return refuse("authorization does not match connection")
	case in.GetTargetId() == "":
		return refuse("target id is empty")
	case in.GetProtocol() != protocol:
		return refuse("session input is for another protocol")
	case in.GetUpstreamServerName() == "":
		return refuse("upstream server name is empty")
	case !x509.NewCertPool().AppendCertsFromPEM([]byte(in.GetUpstreamCaPem())):
		return refuse("upstream CA bundle holds no certificate: system roots are never used")
	case in.GetExpiration() == nil || !in.GetExpiration().IsValid() || !in.GetExpiration().AsTime().After(time.Now()):
		return refuse("session authorization has no expiration or has expired")
	case len(in.GetInjectedCredential()) == 0:
		return refuse("no injected credential")
	}
	host, port, err := net.SplitHostPort(in.GetUpstreamAddress())
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
		return refuse("upstream address must be host:port")
	}
	cred := &services.DatabaseInjectedCredential{}
	// The error of the decryption is dropped, as it may hold what it read.
	if err := df(ctx, in.GetInjectedCredential(), cred); err != nil {
		return refuse("injected credential cannot be decrypted")
	}
	if cred.GetUsername() == "" || cred.GetPassword() == "" {
		return refuse("injected credential needs a username and a password")
	}
	return &Input{
		SessionId:    in.GetSessionId(),
		ConnectionId: in.GetConnectionId(),
		TargetId:     in.GetTargetId(),
		Address:      in.GetUpstreamAddress(),
		ServerName:   in.GetUpstreamServerName(),
		CAPEM:        []byte(in.GetUpstreamCaPem()),
		User:         cred.GetUsername(),
		Password:     cred.GetPassword(),
		Expiration:   in.GetExpiration().AsTime(),
	}, nil
}
