// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package mcsconnect rewrites the client's MCS Connect Initial PDU
// (MS-RDPBCGR 2.2.1.3) before the worker sends it to the RDP server. It names
// the security protocol of the server leg, removes redirection channels and
// drops the offer of a UDP transport, which would pass around the worker. It
// also rewrites the server's reply to match what the client asked for.
// Nothing calls it yet.
package mcsconnect

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/channels"
)

// ErrMalformed means the PDU did not follow the protocol, or used a part of it
// that the worker does not support.
var ErrMalformed = errors.New("malformed rdp mcs connect initial")

const (
	csCore       = 0xc001
	csSecurity   = 0xc002
	csNet        = 0xc003
	csCluster    = 0xc004
	csMonitor    = 0xc005
	csMsgChannel = 0xc006
	csMonitorEx  = 0xc008

	// serverSelectedProtocolAt is the offset of that field in the core data.
	serverSelectedProtocolAt = 212

	// maxPerLen is the largest unfragmented PER length.
	maxPerLen = 0x3fff
)

var (
	x224Data = []byte{0x02, 0xf0, 0x80}
	// t124 is the start of the GCC connect data: the T.124 object identifier.
	t124 = []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}
	// createRequest is the start of the conference create request, up to the
	// length of the client data blocks. It ends with the key "Duca".
	createRequest = []byte{0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00, 'D', 'u', 'c', 'a'}
)

// Result is a rewritten Connect Initial PDU.
type Result struct {
	// PDU is the whole packet to send to the server.
	PDU []byte
	// Channels describes the requested static channels. It is nil when the
	// client requested none.
	Channels *channels.Result
}

// Rewrite rewrites pdu, one whole TPKT packet read from the client.
// serverProtocol is the protocol the RDP server selected for the worker. A
// static channel is kept only when keep names it.
func Rewrite(pdu []byte, serverProtocol uint32, keep ...string) (*Result, error) {
	if len(pdu) < 7 || pdu[0] != 3 || pdu[1] != 0 ||
		int(binary.BigEndian.Uint16(pdu[2:])) != len(pdu) || !bytes.Equal(pdu[4:7], x224Data) {
		return nil, ErrMalformed
	}
	// Connect-Initial ::= [APPLICATION 101]
	if len(pdu) < 9 || pdu[7] != 0x7f || pdu[8] != 0x65 {
		return nil, ErrMalformed
	}
	body, rest, ok := berValue(pdu[9:])
	if !ok || len(rest) != 0 {
		return nil, ErrMalformed
	}
	// The domain selectors, the upward flag and three sets of domain
	// parameters are passed on as they are.
	tail := body
	for _, tag := range []byte{0x04, 0x04, 0x01, 0x30, 0x30, 0x30} {
		if len(tail) == 0 || tail[0] != tag {
			return nil, ErrMalformed
		}
		if _, tail, ok = berValue(tail[1:]); !ok {
			return nil, ErrMalformed
		}
	}
	head := body[:len(body)-len(tail)]
	if len(tail) == 0 || tail[0] != 0x04 {
		return nil, ErrMalformed
	}
	userData, rest, ok := berValue(tail[1:])
	if !ok || len(rest) != 0 || !bytes.HasPrefix(userData, t124) {
		return nil, ErrMalformed
	}

	connectPDU, rest, ok := perValue(userData[len(t124):])
	if !ok || len(rest) != 0 || !bytes.HasPrefix(connectPDU, createRequest) {
		return nil, ErrMalformed
	}
	blocks, rest, ok := perValue(connectPDU[len(createRequest):])
	if !ok || len(rest) != 0 {
		return nil, ErrMalformed
	}

	res := &Result{}
	blocks, err := res.rewriteBlocks(blocks, serverProtocol, keep)
	if err != nil {
		return nil, err
	}

	if len(blocks) > maxPerLen {
		return nil, ErrMalformed
	}
	connectPDU = append(append([]byte(nil), createRequest...), perLen(len(blocks))...)
	connectPDU = append(connectPDU, blocks...)
	if len(connectPDU) > maxPerLen {
		return nil, ErrMalformed
	}
	userData = append(append([]byte(nil), t124...), perLen(len(connectPDU))...)
	userData = append(userData, connectPDU...)

	body = append(append([]byte(nil), head...), 0x04)
	body = append(append(body, berLen(len(userData))...), userData...)

	out := append([]byte{3, 0, 0, 0}, x224Data...)
	out = append(append(out, 0x7f, 0x65), berLen(len(body))...)
	out = append(out, body...)
	if len(out) > 0xffff {
		return nil, ErrMalformed
	}
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	res.PDU = out
	return res, nil
}

// rewriteBlocks returns the client data blocks to send to the server. Block
// types that are not known here are dropped, including the multitransport one.
func (res *Result) rewriteBlocks(in []byte, serverProtocol uint32, keep []string) ([]byte, error) {
	var out []byte
	seen := map[uint16]bool{}
	for len(in) > 0 {
		if len(in) < 4 {
			return nil, ErrMalformed
		}
		kind := binary.LittleEndian.Uint16(in)
		size := int(binary.LittleEndian.Uint16(in[2:]))
		if size < 4 || size > len(in) || seen[kind] {
			return nil, ErrMalformed
		}
		seen[kind] = true
		block := in[:size]
		in = in[size:]
		switch kind {
		case csCore:
			// Without the field the server cannot check the protocol.
			if size < serverSelectedProtocolAt+4 {
				return nil, ErrMalformed
			}
			block = append([]byte(nil), block...)
			binary.LittleEndian.PutUint32(block[serverSelectedProtocolAt:], serverProtocol)
		case csNet:
			filtered, err := channels.Filter(block, keep...)
			if err != nil {
				return nil, ErrMalformed
			}
			res.Channels = filtered
			block = filtered.Block
		case csSecurity, csCluster, csMonitor, csMsgChannel, csMonitorEx:
		default:
			continue
		}
		out = append(out, block...)
	}
	if !seen[csCore] {
		return nil, ErrMalformed
	}
	return out, nil
}

// berValue splits a definite BER length and its value off b.
func berValue(b []byte) (value, rest []byte, ok bool) {
	if len(b) == 0 {
		return nil, nil, false
	}
	n, used := int(b[0]), 1
	switch {
	case b[0] < 0x80:
	case b[0] == 0x81 && len(b) >= 2:
		n, used = int(b[1]), 2
	case b[0] == 0x82 && len(b) >= 3:
		n, used = int(binary.BigEndian.Uint16(b[1:])), 3
	default:
		return nil, nil, false
	}
	if n > len(b)-used {
		return nil, nil, false
	}
	return b[used : used+n], b[used+n:], true
}

func berLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n <= 0xff:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

// perValue splits an unfragmented PER length and its value off b.
func perValue(b []byte) (value, rest []byte, ok bool) {
	if len(b) == 0 {
		return nil, nil, false
	}
	n, used := int(b[0]), 1
	if b[0]&0x80 != 0 {
		if b[0]&0x40 != 0 || len(b) < 2 {
			return nil, nil, false
		}
		n, used = int(b[0]&0x3f)<<8|int(b[1]), 2
	}
	if n > len(b)-used {
		return nil, nil, false
	}
	return b[used : used+n], b[used+n:], true
}

// perLen encodes n, which must not exceed maxPerLen.
func perLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{0x80 | byte(n>>8), byte(n)}
}
