// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mongodb/wire"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/upstreamauth"
)

const (
	// The user is looked up in this database.
	authDatabase = "admin"
	mechanism    = "SCRAM-SHA-256"
	// minWireVersion is that of MongoDB 4.4, the first with the hello command
	// in every supported release.
	minWireVersion = 9
	// maxLoginMessage bounds a message received during the login.
	maxLoginMessage = 1 << 20
)

// server is a logged in connection.
type server struct {
	conn   net.Conn
	limits limits
}

// limits are what the server said about itself that a client needs.
type limits struct {
	maxBSON, maxMessage, maxBatch, minWire, maxWire, sessionMinutes int32
	mongos                                                          bool
}

// login verifies the server over TLS and signs in with SCRAM-SHA-256. The
// server must prove it knows the password too.
func login(ctx context.Context, raw net.Conn, tlsCfg *tls.Config, user, password string) (*server, error) {
	conn := tls.Client(raw, tlsCfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: TLS verification or handshake failed", ErrRefused)
	}
	var id int32
	run := func(cmd wire.Doc) ([]byte, error) {
		id++
		if err := wire.Write(conn, wire.Message{RequestID: id, OpCode: wire.OpMsg, Body: wire.DocBody(cmd.Encode())}); err != nil {
			return nil, fmt.Errorf("%w: the server connection was lost", ErrRefused)
		}
		doc, _, err := readReply(conn, id, maxLoginMessage)
		if err != nil {
			return nil, err
		}
		if code := replyCode(doc); code != "" {
			// The message of the server is not passed on.
			return nil, fmt.Errorf("%w (error %s)", ErrServer, code)
		}
		return doc, nil
	}

	hello, err := run(wire.Doc{{Name: "hello", Value: int32(1)}, {Name: "$db", Value: authDatabase}})
	if err != nil {
		return nil, err
	}
	s := &server{conn: conn}
	for _, f := range []struct {
		name string
		to   *int32
	}{
		{"maxBsonObjectSize", &s.limits.maxBSON},
		{"maxMessageSizeBytes", &s.limits.maxMessage},
		{"maxWriteBatchSize", &s.limits.maxBatch},
		{"minWireVersion", &s.limits.minWire},
		{"maxWireVersion", &s.limits.maxWire},
		{"logicalSessionTimeoutMinutes", &s.limits.sessionMinutes},
	} {
		e, _ := wire.Lookup(hello, f.name)
		n, ok := e.Int()
		if ok && n >= 0 && n <= 1<<30 {
			*f.to = int32(n)
		}
	}
	if s.limits.maxWire < minWireVersion {
		return nil, fmt.Errorf("%w: the server is older than MongoDB 4.4", ErrRefused)
	}
	if e, ok := wire.Lookup(hello, "msg"); ok {
		v, _ := e.Str()
		s.limits.mongos = v == "isdbgrid"
	}

	scram, err := upstreamauth.NewSCRAM(user, password)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot start the login", ErrRefused)
	}
	reply, err := run(wire.Doc{
		{Name: "saslStart", Value: int32(1)},
		{Name: "mechanism", Value: mechanism},
		{Name: "payload", Value: scram.First()},
		{Name: "options", Value: wire.Doc{{Name: "skipEmptyExchange", Value: true}}},
		{Name: "$db", Value: authDatabase},
	})
	if err != nil {
		return nil, err
	}
	payload, conversation, done, err := saslReply(reply)
	if err != nil || done {
		return nil, fmt.Errorf("%w: unexpected login reply", ErrRefused)
	}
	final, err := scram.Final(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: unacceptable SCRAM challenge", ErrRefused)
	}
	next := func(payload []byte) ([]byte, error) {
		return run(wire.Doc{
			{Name: "saslContinue", Value: int32(1)},
			{Name: "conversationId", Value: conversation},
			{Name: "payload", Value: payload},
			{Name: "$db", Value: authDatabase},
		})
	}
	if reply, err = next(final); err != nil {
		return nil, err
	}
	payload, _, done, err = saslReply(reply)
	if err != nil {
		return nil, err
	}
	if err := scram.Verify(payload); err != nil {
		return nil, fmt.Errorf("%w: the server did not prove it knows the password", ErrRefused)
	}
	// A server that does not skip the empty exchange needs one more round.
	if !done {
		if reply, err = next([]byte{}); err != nil {
			return nil, err
		}
		if _, _, done, err = saslReply(reply); err != nil || !done {
			return nil, fmt.Errorf("%w: the login did not finish", ErrRefused)
		}
	}
	return s, nil
}

func saslReply(doc []byte) (payload []byte, conversation int32, done bool, err error) {
	p, _ := wire.Lookup(doc, "payload")
	payload, okPayload := p.Bytes()
	c, _ := wire.Lookup(doc, "conversationId")
	id, okID := c.Int()
	d, okDone := wire.Lookup(doc, "done")
	if !okPayload || !okID || !okDone || d.Type != wire.TypeBool {
		return nil, 0, false, fmt.Errorf("%w: unexpected login reply", ErrRefused)
	}
	n, _ := d.Int()
	return payload, int32(id), n == 1, nil
}
