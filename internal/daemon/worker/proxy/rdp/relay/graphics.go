// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"encoding/binary"
)

// A recording has to be played back by a decoder that knows bitmap updates
// only: uncompressed, interleaved RLE and RDP 6.0 bitmaps. So on a recorded
// connection the client is made to offer no drawing orders, bulk compression,
// surface commands or lossy bitmaps, and a server that sends other graphics
// updates all the same is refused. Bitmap data is not looked at. Section
// numbers are of MS-RDPBCGR.

const (
	// Flags of the basic security header (2.2.8.1.1.2.1).
	secEncrypt    = 0x0008
	secInfoPkt    = 0x0040
	secLicensePkt = 0x0080

	// The client info flags that ask for bulk compression (2.2.1.11.1.1):
	// INFO_COMPRESSION and the compression type.
	infoCompression = 0x00000080 | 0x00001e00
	// packetCompressed marks compressed data in a share data header or a
	// fast-path update.
	packetCompressed = 0x20

	// Share control PDU types (2.2.8.1.1.1.1).
	demandActive  = 0x01
	confirmActive = 0x03
	dataPDU       = 0x07

	// The pduType2 of a slow-path graphics update (2.2.9.1.1.3), and the update
	// types that pass: bitmap, palette and synchronize. 0 is drawing orders.
	dataUpdate        = 0x02
	updateBitmap      = 0x0001
	updateSynchronize = 0x0003

	// Capability sets (2.2.7).
	capBitmap          = 0x0002
	capOrder           = 0x0003
	capOffscreenCache  = 0x0011
	capDrawNineGrid    = 0x0015
	capDrawGdiPlus     = 0x0016
	capWindowList      = 0x0018
	capDesktopComposer = 0x0019
	capSurfaceCommands = 0x001c
	// orderCapLen is the length of the order set, with its header.
	orderCapLen = 88
	// lossyBitmaps are the drawingFlags of the bitmap set that allow colour
	// loss and chroma subsampling in RDP 6.0 bitmaps.
	lossyBitmaps = 0x02 | 0x04
)

// graphics holds what a recorded connection has passed. Each field is used by
// one direction only.
type graphics struct {
	io uint16
	// infoSeen is set by the client info packet, the first data of the client.
	infoSeen bool
	// active is set by the first Demand Active of the server, after which no
	// packet is taken for a licensing one.
	active bool
}

// licensing reports whether data starts with the security header of a licensing
// packet. As a share control header it would have no PDU type.
func licensing(data []byte) bool {
	return len(data) >= 4 && binary.LittleEndian.Uint16(data)&secLicensePkt != 0 &&
		binary.LittleEndian.Uint16(data[2:]) == 0
}

// client returns the packet to send to the server in place of pdu, which
// fromClient let through: pdu itself, or a copy that offers less.
func (g *graphics) client(pdu []byte) ([]byte, error) {
	if pdu[0] != 3 || pdu[mcsAt] != sendDataRequest || binary.BigEndian.Uint16(pdu[channelAt:]) != g.io {
		return pdu, nil
	}
	// Initiator, channel, priority, then a PER length of one or two bytes.
	at := channelAt + 3
	if len(pdu) < at+2 {
		return nil, ErrRefused
	}
	size, start := int(pdu[at]), at+1
	switch pdu[at] & 0xc0 {
	case 0x80:
		size, start = int(pdu[at]&0x3f)<<8|int(pdu[at+1]), at+2
	case 0xc0:
		return nil, ErrRefused
	}
	if start+size != len(pdu) {
		return nil, ErrRefused
	}
	out := bytes.Clone(pdu)
	data := out[start:]
	if !g.infoSeen {
		// Security header, code page, then the flags (2.2.1.11.1.1).
		if len(data) < 12 {
			return nil, ErrRefused
		}
		if sec := binary.LittleEndian.Uint16(data); sec&secInfoPkt == 0 || sec&secEncrypt != 0 {
			return nil, ErrRefused
		}
		flags := binary.LittleEndian.Uint32(data[8:])
		binary.LittleEndian.PutUint32(data[8:], flags&^infoCompression)
		g.infoSeen = true
		return out, nil
	}
	if licensing(data) {
		return out, nil
	}
	for len(data) > 3 {
		size := int(binary.LittleEndian.Uint16(data))
		if size == flowControl {
			if len(data) < flowControlLen {
				return nil, ErrRefused
			}
			data = data[flowControlLen:]
			continue
		}
		if size < 6 || size > len(data) {
			return nil, ErrRefused
		}
		if data[2]&0x0f == confirmActive {
			if err := restrict(data[6:size]); err != nil {
				return nil, err
			}
		}
		data = data[size:]
	}
	return out, nil
}

// restrict changes body, a Confirm Active PDU after its share control header,
// to offer only what a recording can be played back from (2.2.1.13.2).
func restrict(body []byte) error {
	// Share ID, originator, then the lengths of the source descriptor and of
	// the capability sets.
	if len(body) < 10 {
		return ErrRefused
	}
	// The descriptor, then the number of sets and two bytes of padding.
	at := 10 + int(binary.LittleEndian.Uint16(body[6:]))
	if len(body) < at+4 {
		return ErrRefused
	}
	count := int(binary.LittleEndian.Uint16(body[at:]))
	at += 4
	var bitmap, order bool
	for range count {
		if len(body) < at+4 {
			return ErrRefused
		}
		kind, size := binary.LittleEndian.Uint16(body[at:]), int(binary.LittleEndian.Uint16(body[at+2:]))
		if size < 4 || at+size > len(body) {
			return ErrRefused
		}
		set := body[at+4 : at+size]
		switch kind {
		case capBitmap:
			if len(set) < 20 {
				return ErrRefused
			}
			set[19] &^= lossyBitmaps
			bitmap = true
		case capOrder:
			if size != orderCapLen {
				return ErrRefused
			}
			// orderFlags without ORDERFLAGS_EXTRA_FLAGS, then no entry of
			// orderSupport and no orderSupportExFlags.
			set[30] &^= 0x80
			clear(set[32:64])
			clear(set[66:68])
			order = true
		// Each begins with the support level of a way of drawing with orders,
		// or the flags of the surface commands.
		case capOffscreenCache, capDrawNineGrid, capDrawGdiPlus, capWindowList, capSurfaceCommands:
			if len(set) < 4 {
				return ErrRefused
			}
			clear(set[:4])
		case capDesktopComposer:
			if len(set) < 2 {
				return ErrRefused
			}
			clear(set[:2])
		}
		at += size
	}
	// Every client must send these two sets, and nothing may follow the last.
	if !bitmap || !order || at != len(body) {
		return ErrRefused
	}
	return nil
}

// server refuses a packet with compressed data, or with graphics that can not
// be played back. checkServer has already let pdu through.
func (g *graphics) server(pdu []byte) error {
	if pdu[0] != 3 {
		return fastPath(pdu)
	}
	if len(pdu) < channelAt+4 || pdu[mcsAt] != sendDataIndication ||
		binary.BigEndian.Uint16(pdu[channelAt:]) != g.io {
		return nil
	}
	at := channelAt + 4
	if pdu[at-1]&0x80 != 0 {
		at++
	}
	data := pdu[min(at, len(pdu)):]
	if !g.active && licensing(data) {
		return nil
	}
	// The same walk as checkServer.
	for len(data) > 3 {
		size := int(binary.LittleEndian.Uint16(data))
		if size == flowControl {
			data = data[min(flowControlLen, len(data)):]
			continue
		}
		if size < 4 || size > len(data) {
			break
		}
		switch data[2] & 0x0f {
		case demandActive:
			g.active = true
		case dataPDU:
			// Share control header, share ID, padding, stream, length,
			// pduType2, compression type and compressed length.
			if size < 18 || data[15]&packetCompressed != 0 {
				return ErrRefused
			}
			if data[14] != dataUpdate {
				break
			}
			if size < 20 {
				return ErrRefused
			}
			if kind := binary.LittleEndian.Uint16(data[18:]); kind < updateBitmap || kind > updateSynchronize {
				return ErrRefused
			}
		}
		data = data[size:]
	}
	return nil
}

// fastPath walks the updates of a fast-path output packet (2.2.9.1.2), which
// readPacket has read whole.
func fastPath(pdu []byte) error {
	at := 2
	if pdu[1]&0x80 != 0 {
		at = 3
	}
	for at < len(pdu) {
		header := pdu[at]
		at++
		// Update code, fragmentation, then whether a compression byte follows.
		switch header >> 6 {
		case 0:
		case 2:
			if at >= len(pdu) || pdu[at]&packetCompressed != 0 {
				return ErrRefused
			}
			at++
		default:
			return ErrRefused
		}
		switch header & 0x0f {
		// Bitmap, palette, synchronize and the pointer updates. Among those
		// left out are drawing orders (0) and surface commands (4).
		case 0x1, 0x2, 0x3, 0x5, 0x6, 0x8, 0x9, 0xa, 0xb, 0xc:
		default:
			return ErrRefused
		}
		if at+2 > len(pdu) {
			return ErrRefused
		}
		at += 2 + int(binary.LittleEndian.Uint16(pdu[at:]))
		if at > len(pdu) {
			return ErrRefused
		}
	}
	return nil
}
