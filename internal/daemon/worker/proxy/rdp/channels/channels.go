// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package channels removes static virtual channels from the client network
// data of an RDP connection (TS_UD_CS_NET, MS-RDPBCGR 2.2.1.3.4). Channels
// move clipboard, drive, printer, port, smart card and, through dynamic
// channels, audio input and USB data around a session recording, so a channel
// is kept only when it is named. Nothing calls it yet.
package channels

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	blockType = 0xc003
	headerLen = 8
	entryLen  = 12
	// maxChannels is the protocol's limit of static virtual channels.
	maxChannels = 31
)

// ErrMalformed means the block did not follow the protocol.
var ErrMalformed = errors.New("malformed rdp channel list")

// Result is a filtered channel list.
type Result struct {
	// Block is the client network data holding only the kept channels.
	Block []byte
	// Kept has one element per requested channel, in order, so that the reply
	// to the client can mark the removed ones.
	Kept []bool
	// Removed are the names of the removed channels, lower case, for logging.
	Removed []string
}

// Filter keeps the channels of block whose name is in keep, ignoring case. With
// no names every channel is removed.
func Filter(block []byte, keep ...string) (*Result, error) {
	if len(block) < headerLen || binary.LittleEndian.Uint16(block) != blockType ||
		int(binary.LittleEndian.Uint16(block[2:])) != len(block) {
		return nil, ErrMalformed
	}
	count := binary.LittleEndian.Uint32(block[4:])
	if count > maxChannels || len(block) != headerLen+int(count)*entryLen {
		return nil, ErrMalformed
	}
	res := &Result{Block: append([]byte(nil), block[:headerLen]...)}
	kept := 0
	for i := range int(count) {
		entry := block[headerLen+i*entryLen:][:entryLen]
		raw, _, ok := bytes.Cut(entry[:8], []byte{0})
		if !ok || !printable(raw) {
			return nil, ErrMalformed
		}
		name := strings.ToLower(string(raw))
		allowed := false
		for _, k := range keep {
			allowed = allowed || strings.EqualFold(k, name)
		}
		res.Kept = append(res.Kept, allowed)
		if !allowed {
			res.Removed = append(res.Removed, name)
			continue
		}
		res.Block = append(res.Block, entry...)
		kept++
	}
	binary.LittleEndian.PutUint16(res.Block[2:], uint16(len(res.Block)))
	binary.LittleEndian.PutUint32(res.Block[4:], uint32(kept))
	return res, nil
}

func printable(b []byte) bool {
	for _, c := range b {
		if c <= 0x20 || c > 0x7e {
			return false
		}
	}
	return len(b) > 0
}
