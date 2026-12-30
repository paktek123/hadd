// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package handler is the worker proxy handler of rdp sessions with an injected
// credential (docs/rfc/rdp-injection-recording.md). It signs in to the server
// with package handshake and joins the two legs with package relay. Importing
// it registers it. A session without an injected credential is relayed as tcp
// and never reaches it.
package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/handshake"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/nla"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/relay"
	"github.com/paktek123/hadd/internal/event"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// handshakeTimeout bounds the handshake. A client asks its user about the
// worker's certificate during it, so it is generous.
const handshakeTimeout = 2 * time.Minute

// Errors carry no session content, credential or text of the server.
var (
	errRefused    = errors.New("rdp session refused")
	errConnection = errors.New("rdp connection ended with an error")
	// errNotRecorded wraps errRefused.
	errNotRecorded     = fmt.Errorf("%w: the session cannot be recorded", errRefused)
	errRecordingFailed = errors.New("rdp session recording failed")
)

func init() {
	if err := proxy.RegisterHandler(proxy.RdpHandlerName, newHandler(handshake.Open)); err != nil {
		panic(err)
	}
}

// opener is handshake.Open; tests replace it.
type opener func(ctx context.Context, client, server net.Conn, opts handshake.Options) (*handshake.Conns, error)

// input is a checked session input. The credential is secret.
type input struct {
	sessionId  string
	serverCA   string
	serverName string
	credential nla.Credential
	expiration time.Time
	// record is set when the session must be recorded.
	record bool
}

// decode reads and checks pb. Anything missing or invalid is an error, so the
// session is refused before any byte is relayed.
func decode(ctx context.Context, df proxy.DecryptFn, pb *anypb.Any, connId string) (*input, error) {
	if df == nil || pb == nil || connId == "" {
		return nil, errRefused
	}
	in := &services.RdpSessionInput{}
	record := pb.MessageIs(&services.RdpRecordedSessionInput{})
	if record {
		recorded := &services.RdpRecordedSessionInput{}
		if pb.UnmarshalTo(recorded) != nil || recorded.GetSession() == nil {
			return nil, errRefused
		}
		in = recorded.GetSession()
	} else if pb.UnmarshalTo(in) != nil {
		return nil, errRefused
	}
	exp := in.GetExpiration()
	switch {
	case in.GetSessionId() == "", in.GetTargetId() == "", in.GetConnectionId() != connId:
		return nil, errRefused
	case in.GetUpstreamServerName() == "", !x509.NewCertPool().AppendCertsFromPEM([]byte(in.GetUpstreamCaPem())):
		return nil, errRefused
	case exp == nil, !exp.IsValid(), !exp.AsTime().After(time.Now()):
		return nil, errRefused
	case len(in.GetInjectedCredential()) == 0:
		return nil, errRefused
	}
	host, port, err := net.SplitHostPort(in.GetUpstreamAddress())
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
		return nil, errRefused
	}
	cred := &services.RdpInjectedCredential{}
	defer proto.Reset(cred)
	// The error of the decryption is dropped, as it may hold what it read.
	if df(ctx, in.GetInjectedCredential(), cred) != nil || cred.GetUsername() == "" || cred.GetPassword() == "" {
		return nil, errRefused
	}
	return &input{
		sessionId:  in.GetSessionId(),
		serverCA:   in.GetUpstreamCaPem(),
		serverName: in.GetUpstreamServerName(),
		credential: nla.Credential{User: cred.GetUsername(), Domain: cred.GetDomain(), Password: cred.GetPassword()},
		expiration: exp.AsTime(),
		record:     record,
	}, nil
}

// clientCertificate returns a new self-signed certificate for the user's RDP
// client. That leg runs inside the session proxy, which is what authenticates
// the worker, so the client has nothing to check it against.
func clientCertificate(expiration time.Time) (tls.Certificate, error) {
	// RSA, as not every RDP client accepts other keys.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "hadd worker"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     expiration.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func newHandler(open opener) proxy.Handler {
	return func(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, _ proxy.RecordingManager, _ ...proxy.Option) (proxy.ProxyConnFn, error) {
		const op = "rdp.handler"
		if conn == nil {
			return nil, errRefused
		}
		refuse := func(err error) (proxy.ProxyConnFn, error) {
			_ = conn.Close()
			return nil, err
		}
		if pd == nil {
			return refuse(errRefused)
		}
		in, err := decode(controlCtx, df, pb, connId)
		if err != nil {
			return refuse(err)
		}
		cert, err := clientCertificate(in.expiration)
		if err != nil {
			return refuse(errRefused)
		}
		// A session that must be recorded is refused before the server is
		// reached when the recording can not be started.
		var recording Recording
		abandon := func() {
			if recording != nil {
				recording.Abandon()
			}
		}
		if in.record {
			recorder := installedRecorder()
			if recorder == nil {
				return refuse(errNotRecorded)
			}
			recording, err = recorder.Start(controlCtx, in.sessionId, connId)
			if err != nil || recording == nil {
				// The error is dropped, as it may hold what it read.
				recording = nil
				return refuse(errNotRecorded)
			}
		}
		// The worker expects the server to have been reached when the handler
		// returns.
		server, err := pd.Dial(controlCtx)
		if err != nil {
			abandon()
			return refuse(errors.New("cannot reach the rdp server"))
		}
		// In case the returned function is never called.
		unused := context.AfterFunc(dataCtx, func() { _ = server.Close(); abandon() })
		return func() {
			if !unused() {
				_ = conn.Close()
				return
			}
			// Nothing has been recorded until the relay starts.
			relayed := false
			defer func() {
				if !relayed {
					abandon()
				}
			}()
			defer server.Close()
			defer conn.Close()
			ctx, stop := context.WithDeadline(dataCtx, in.expiration)
			defer stop()
			failed := func() {
				if ctx.Err() == nil {
					// The error is not logged, as it may quote either side.
					event.WriteError(dataCtx, op, errConnection, event.WithInfo("session_id", in.sessionId, "connection_id", connId))
				}
			}
			openCtx, done := context.WithTimeout(ctx, handshakeTimeout)
			conns, err := open(openCtx, conn, server, handshake.Options{
				ClientCertificate: cert,
				ServerCA:          in.serverCA,
				ServerName:        in.serverName,
				Credential:        in.credential,
			})
			done()
			if err != nil {
				failed()
				return
			}
			relayed = true
			if recording == nil {
				if relay.Run(ctx, conns.Client, conns.Server, conns.Relay) != nil {
					failed()
				}
				return
			}
			// A packet that can not be recorded is not forwarded and ends the
			// connection.
			if relay.RunCaptured(ctx, conns.Client, conns.Server, conns.Relay, recording.Capture) != nil {
				failed()
			}
			// Finishing the recording uploads it, which takes a while: the
			// connections are closed first.
			_ = conn.Close()
			_ = server.Close()
			if recording.Close() != nil {
				event.WriteError(dataCtx, op, errRecordingFailed, event.WithInfo("session_id", in.sessionId, "connection_id", connId))
			}
		}, nil
	}
}
