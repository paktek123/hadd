// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handshake

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

// serverCapabilities are offered to the client. TLS is not offered, as the
// client leg runs inside the encrypted session proxy, and neither are
// compression or LOAD DATA LOCAL.
const serverCapabilities = clientLongPassword | clientLongFlag | clientConnectWithDB |
	clientProtocol41 | clientTransactions | clientSecureConnection |
	clientMultiResults | clientPluginAuth | clientLenencAuthData

// Client is what a client asked for at login.
type Client struct {
	// Database is the database the client selected, if any.
	Database string
	// Capabilities are the client's flags limited to those offered.
	Capabilities uint32
	// seq is the sequence number of the reply.
	seq uint8
}

// ReadClient greets the client and reads its login. The user name and
// authentication data are discarded. The caller logs in to the server and only
// then calls Accept.
func ReadClient(c io.ReadWriter, serverVersion string, connectionID uint32) (*Client, error) {
	if serverVersion == "" || len(serverVersion) > 64 {
		return nil, fmt.Errorf("%w: server version", ErrRefused)
	}
	for i := 0; i < len(serverVersion); i++ {
		if serverVersion[i] < 0x20 || serverVersion[i] > 0x7e {
			return nil, fmt.Errorf("%w: server version", ErrRefused)
		}
	}
	salt := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("%w: no random data", ErrRefused)
	}
	for i := range salt {
		// The challenge must not contain NUL.
		salt[i] = salt[i]%94 + 33
	}
	g := append([]byte{10}, serverVersion...)
	g = append(g, 0)
	g = binary.LittleEndian.AppendUint32(g, connectionID)
	g = append(append(g, salt[:8]...), 0)
	caps := uint32(serverCapabilities)
	g = binary.LittleEndian.AppendUint16(g, uint16(caps))
	g = append(g, charsetUTF8, 2, 0) // status: autocommit
	g = binary.LittleEndian.AppendUint16(g, uint16(caps>>16))
	g = append(g, 21)
	g = append(g, make([]byte, 10)...)
	g = append(append(g, salt[8:]...), 0)
	g = append(append(g, nativePlugin...), 0)
	if err := writePacket(c, 0, g); err != nil {
		return nil, err
	}
	p, err := readPacket(c, 1)
	if err != nil {
		return nil, err
	}
	return parseLogin(p)
}

func parseLogin(p []byte) (*Client, error) {
	b := &buffer{b: p}
	caps := b.uint32()
	if b.bad || caps&clientProtocol41 == 0 || caps&clientSecureConnection == 0 {
		return nil, fmt.Errorf("%w: protocol 4.1 is required", ErrRefused)
	}
	if caps&(clientSSL|clientCompress) != 0 {
		return nil, fmt.Errorf("%w: TLS and compression are not offered on this leg", ErrRefused)
	}
	b.next(4 + 1 + 23) // maximum packet size, character set, filler
	b.cstring()        // user name, discarded
	n := int(b.uint8())
	if caps&clientLenencAuthData != 0 && n >= 0xfb {
		return nil, ErrMalformed
	}
	b.next(n) // authentication data, discarded
	out := &Client{Capabilities: caps & serverCapabilities, seq: 2}
	if caps&clientConnectWithDB != 0 {
		out.Database = b.cstring()
	}
	if b.bad {
		return nil, ErrMalformed
	}
	return out, nil
}

// Accept tells the client that the login succeeded.
func (cl *Client) Accept(w io.Writer) error {
	// OK: no rows, no insert id, autocommit, no warnings.
	return writePacket(w, cl.seq, []byte{0, 0, 0, 2, 0, 0, 0})
}
