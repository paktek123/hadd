// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mcsconnect

import (
	"bytes"
	"encoding/binary"
)

const (
	scCore = 0x0c01
	scNet  = 0x0c03
	// scMessageChannel holds the ID of the MCS message channel.
	scMessageChannel = 0x0c04

	// firstRefusedID is the first of the channel IDs given to removed
	// channels. Servers number their channels upwards from 1001, so these do
	// not collide with any they hand out.
	firstRefusedID = 0xff00

	// skipChannelJoin in the server core data lets a client skip joining
	// channels.
	skipChannelJoin = 0x08
)

// createResponse is what follows the connect PDU length in a conference create
// response, up to the length of the server data blocks. It ends with "McDn".
var createResponse = []byte{0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00, 'M', 'c', 'D', 'n'}

// Response is a rewritten Connect Response PDU.
type Response struct {
	// PDU is the whole packet to send to the client.
	PDU []byte
	// Refused are the channel IDs given to the removed channels. The server
	// does not know them: the worker must answer the client's requests to
	// join them itself and drop whatever the client sends on them.
	Refused []uint16
	// IOChannel is the server's I/O channel.
	IOChannel uint16
	// MessageChannel is the server's message channel, or zero when it gave
	// none.
	MessageChannel uint16
}

// RewriteResponse rewrites pdu, the server's MCS Connect Response
// (MS-RDPBCGR 2.2.1.4), to match what the client asked for. clientProtocols
// are the protocols the client offered. kept is channels.Result.Kept of the
// client's request, or nil when it asked for no channels; the client is given
// one channel ID for each channel it asked for.
func RewriteResponse(pdu []byte, clientProtocols uint32, kept []bool) (*Response, error) {
	if len(pdu) < 9 || pdu[0] != 3 || pdu[1] != 0 ||
		int(binary.BigEndian.Uint16(pdu[2:])) != len(pdu) || !bytes.Equal(pdu[4:7], x224Data) ||
		// Connect-Response ::= [APPLICATION 102]
		pdu[7] != 0x7f || pdu[8] != 0x66 {
		return nil, ErrMalformed
	}
	body, rest, ok := berValue(pdu[9:])
	if !ok || len(rest) != 0 {
		return nil, ErrMalformed
	}
	// The result, the connect ID and the domain parameters are passed on.
	tail := body
	for _, tag := range []byte{0x0a, 0x02, 0x30} {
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
	// Servers send a connect PDU length that does not match what follows, so
	// it is passed on as it is and not relied on.
	gcc := userData[len(t124):]
	lengthLen := 1
	if len(gcc) > 0 && gcc[0]&0x80 != 0 {
		lengthLen = 2
	}
	if len(gcc) < lengthLen || !bytes.HasPrefix(gcc[lengthLen:], createResponse) {
		return nil, ErrMalformed
	}
	blocks, rest, ok := perValue(gcc[lengthLen+len(createResponse):])
	if !ok || len(rest) != 0 {
		return nil, ErrMalformed
	}

	res := &Response{}
	blocks, err := res.rewriteBlocks(blocks, clientProtocols, kept)
	if err != nil {
		return nil, err
	}
	if len(blocks) > maxPerLen {
		return nil, ErrMalformed
	}

	userData = append(append([]byte(nil), t124...), gcc[:lengthLen]...)
	userData = append(userData, createResponse...)
	userData = append(append(userData, perLen(len(blocks))...), blocks...)
	body = append(append([]byte(nil), head...), 0x04)
	body = append(append(body, berLen(len(userData))...), userData...)
	out := append([]byte{3, 0, 0, 0}, x224Data...)
	out = append(append(out, 0x7f, 0x66), berLen(len(body))...)
	out = append(out, body...)
	if len(body) > 0xffff || len(out) > 0xffff {
		return nil, ErrMalformed
	}
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	res.PDU = out
	return res, nil
}

// rewriteBlocks returns the server data blocks to send to the client.
func (res *Response) rewriteBlocks(in []byte, clientProtocols uint32, kept []bool) ([]byte, error) {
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
		block := append([]byte(nil), in[:size]...)
		in = in[size:]
		switch kind {
		case scCore:
			// version, then the two optional fields.
			if size >= 12 {
				binary.LittleEndian.PutUint32(block[8:], clientProtocols)
			}
			if size >= 16 {
				block[12] &^= skipChannelJoin
			}
		case scMessageChannel:
			if size < 6 {
				return nil, ErrMalformed
			}
			res.MessageChannel = binary.LittleEndian.Uint16(block[4:])
			if res.MessageChannel == 0 || res.MessageChannel >= firstRefusedID {
				return nil, ErrMalformed
			}
		case scNet:
			var err error
			if block, err = res.restore(block, kept); err != nil {
				return nil, err
			}
		}
		out = append(out, block...)
	}
	if !seen[scCore] || !seen[scNet] {
		return nil, ErrMalformed
	}
	return out, nil
}

// restore puts an ID for each removed channel back into the server network
// data, in the place the client asked for it.
func (res *Response) restore(block []byte, kept []bool) ([]byte, error) {
	// Header, I/O channel ID, count, then the IDs, padded to four bytes.
	if len(block) < 8 {
		return nil, ErrMalformed
	}
	res.IOChannel = binary.LittleEndian.Uint16(block[4:])
	if res.IOChannel == 0 || res.IOChannel >= firstRefusedID {
		return nil, ErrMalformed
	}
	count := int(binary.LittleEndian.Uint16(block[6:]))
	ids := block[8:]
	if len(ids) != (count+count%2)*2 {
		return nil, ErrMalformed
	}
	expected := 0
	for _, k := range kept {
		if k {
			expected++
		}
	}
	// A server that answers for another number of channels than it was asked
	// for cannot be matched to the client's list.
	if count != expected || len(kept) > 0xff {
		return nil, ErrMalformed
	}
	out := append([]byte(nil), block[:8]...)
	next := 0
	for i, k := range kept {
		var id uint16
		if k {
			id = binary.LittleEndian.Uint16(ids[next*2:])
			next++
			if id >= firstRefusedID {
				return nil, ErrMalformed
			}
		} else {
			id = firstRefusedID + uint16(i)
			res.Refused = append(res.Refused, id)
		}
		out = binary.LittleEndian.AppendUint16(out, id)
	}
	if len(kept)%2 == 1 {
		out = append(out, 0, 0)
	}
	binary.LittleEndian.PutUint16(out[2:], uint16(len(out)))
	binary.LittleEndian.PutUint16(out[6:], uint16(len(kept)))
	return out, nil
}
