// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package negotiation reads and writes the first exchange of an RDP connection,
// the X.224 connection request and confirm of MS-RDPBCGR 2.2.1.1 and 2.2.1.2,
// for a worker that terminates RDP. Standard RDP security, which does not
// authenticate the server, is always refused. Which of the other protocols to
// use on a leg is the caller's decision. Nothing calls it yet.
package negotiation

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// Security protocols of the negotiation.
const (
	ProtocolSSL    uint32 = 1
	ProtocolHybrid uint32 = 2
)

const (
	maxPDU = 1024

	tpktVersion   = 3
	codeRequest   = 0xe0
	codeConfirm   = 0xd0
	typeRequest   = 1
	typeResponse  = 2
	typeFailure   = 3
	flagCorr      = 0x08
	negotiationLn = 8
	correlationLn = 36
)

var (
	// ErrRefused means the other side asks for a protocol that is not accepted.
	ErrRefused = errors.New("rdp negotiation refused")
	// ErrMalformed means a PDU did not follow the protocol.
	ErrMalformed = errors.New("malformed rdp negotiation")
)

// Request is a client's connection request.
type Request struct {
	// Protocols are the security protocols the client offers.
	Protocols uint32
	// sourceRef is echoed in the confirm.
	sourceRef uint16
}

// readPDU reads one TPKT packet holding an X.224 connection PDU and returns the
// bytes after the TPKT header.
func readPDU(r io.Reader, code byte) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	if head[0] != tpktVersion || head[1] != 0 || n < 4+7 || n > maxPDU {
		return nil, ErrMalformed
	}
	b := make([]byte, n-4)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, ErrMalformed
	}
	// Length indicator, code, two references and the class.
	if int(b[0]) != len(b)-1 || b[1] != code || b[6] != 0 {
		return nil, ErrMalformed
	}
	return b, nil
}

func writePDU(w io.Writer, code byte, dst, src uint16, data []byte) error {
	b := []byte{tpktVersion, 0, 0, 0, byte(6 + len(data)), code, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(11+len(data)))
	binary.BigEndian.PutUint16(b[6:], dst)
	binary.BigEndian.PutUint16(b[8:], src)
	_, err := w.Write(append(b, data...))
	return err
}

func negotiation(kind byte, value uint32) []byte {
	b := []byte{kind, 0, negotiationLn, 0}
	return binary.LittleEndian.AppendUint32(b, value)
}

// ReadRequest reads a client's connection request. A request without a
// negotiation structure offers only standard RDP security and is refused. The
// routing token or cookie, which may name the user, is skipped.
func ReadRequest(r io.Reader) (*Request, error) {
	b, err := readPDU(r, codeRequest)
	if err != nil {
		return nil, err
	}
	req := &Request{sourceRef: binary.BigEndian.Uint16(b[4:])}
	data := b[7:]
	if bytes.HasPrefix(data, []byte("Cookie: ")) {
		_, rest, ok := bytes.Cut(data, []byte("\r\n"))
		if !ok {
			return nil, ErrMalformed
		}
		data = rest
	}
	if len(data) == 0 {
		return nil, ErrRefused
	}
	if len(data) < negotiationLn || data[0] != typeRequest || binary.LittleEndian.Uint16(data[2:]) != negotiationLn {
		return nil, ErrMalformed
	}
	want := negotiationLn
	if data[1]&flagCorr != 0 {
		want += correlationLn
	}
	if len(data) != want {
		return nil, ErrMalformed
	}
	req.Protocols = binary.LittleEndian.Uint32(data[4:])
	return req, nil
}

// Select answers the client with the protocol chosen by the caller, which must
// be one of SSL or Hybrid that the client offered. Otherwise a failure is sent
// and ErrRefused returned.
func (req *Request) Select(w io.Writer, protocol uint32) error {
	if (protocol != ProtocolSSL && protocol != ProtocolHybrid) || req.Protocols&protocol == 0 {
		// SSL_REQUIRED_BY_SERVER or HYBRID_REQUIRED_BY_SERVER.
		code := uint32(1)
		if protocol == ProtocolHybrid {
			code = 5
		}
		if err := writePDU(w, codeConfirm, req.sourceRef, 0x1234, negotiation(typeFailure, code)); err != nil {
			return err
		}
		return ErrRefused
	}
	return writePDU(w, codeConfirm, req.sourceRef, 0x1234, negotiation(typeResponse, protocol))
}

// Connect asks a server for Network Level Authentication (CredSSP over TLS) and
// requires that it is selected.
func Connect(c io.ReadWriter) error {
	if err := writePDU(c, codeRequest, 0, 0, negotiation(typeRequest, ProtocolSSL|ProtocolHybrid)); err != nil {
		return err
	}
	b, err := readPDU(c, codeConfirm)
	if err != nil {
		return err
	}
	data := b[7:]
	if len(data) == 0 {
		return ErrRefused
	}
	if len(data) != negotiationLn || binary.LittleEndian.Uint16(data[2:]) != negotiationLn {
		return ErrMalformed
	}
	if data[0] != typeResponse || binary.LittleEndian.Uint32(data[4:]) != ProtocolHybrid {
		return ErrRefused
	}
	return nil
}
