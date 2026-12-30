// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package relay joins the two legs of an RDP connection the worker has opened,
// packet by packet. The client may send data only on the channels the server
// gave the worker. It is told that it joined the channels the worker removed,
// and what it sends on them is dropped. A server that redirects the client
// elsewhere, past the worker, ends the connection. A recorded connection is
// also kept to graphics that can be played back.
package relay

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
)

// ErrRefused means a packet ended the connection: it was malformed or not one
// the worker passes on. It carries no packet content.
var ErrRefused = errors.New("rdp packet refused")

// ErrCapture means a packet could not be recorded and the connection ended. It
// carries neither the packet nor the recorder's error.
var ErrCapture = errors.New("rdp packet could not be recorded")

// Capture records one packet before the relay passes it on; fromClient says
// which way it goes. It is called in order for each direction, and for both
// directions at the same time. It must not change or keep the packet, and it
// must return once the context of the relay ends.
type Capture func(fromClient bool, packet []byte) error

// The first byte of the MCS PDUs that matter here (T.125).
const (
	erectDomainRequest  = 0x04
	disconnectUltimatum = 0x20 // up to 0x22: the low bits are part of the reason
	attachUserRequest   = 0x28
	attachUserConfirm   = 0x2e
	channelJoinRequest  = 0x38
	channelJoinConfirm  = 0x3e
	sendDataRequest     = 0x64
	sendDataIndication  = 0x68
)

const (
	// mcsAt is where the MCS PDU starts in a TPKT packet with an X.224 data
	// header.
	mcsAt = 7
	// channelAt is where the channel ID is in a join request and in both send
	// data PDUs.
	channelAt = mcsAt + 3
	// serverRedirect is the share control PDU type of a server redirection.
	serverRedirect = 0x0a
	// flowControl in place of a share control length marks a flow control PDU,
	// of flowControlLen bytes.
	flowControl    = 0x8000
	flowControlLen = 8
)

// Channels says which MCS channels the client may use.
type Channels struct {
	// Allowed are the channels the server gave the worker, such as the I/O
	// channel. Data on any other channel that is not refused ends the
	// connection.
	Allowed []uint16
	// Refused are the IDs given to the client for the removed channels.
	Refused []uint16
	// IO is the I/O channel, one of Allowed. A recorded connection needs it.
	IO uint16
}

// Run relays between client and server, the two open legs after the MCS
// connect exchange, until one closes, a packet is refused or ctx ends. It
// closes both. A leg that closes is not an error.
func Run(ctx context.Context, client, server io.ReadWriteCloser, channels Channels) error {
	return run(ctx, client, server, channels, func(bool, []byte) error { return nil }, nil)
}

// RunCaptured is Run for a recorded connection. Every packet that passes from
// one leg to the other is given to capture first; a packet the worker drops,
// refuses or answers itself is not. If capture fails, the packet is not passed
// on, both legs are closed and ErrCapture is returned. A nil capture closes
// both legs without relaying, as does a channels.IO that is not allowed.
//
// The client is made to offer no drawing orders, bulk compression or surface
// commands, and a server that sends any of them ends the connection with
// ErrRefused.
func RunCaptured(ctx context.Context, client, server io.ReadWriteCloser, channels Channels, capture Capture) error {
	if capture == nil {
		_ = client.Close()
		_ = server.Close()
		return ErrCapture
	}
	if channels.IO == 0 || !slices.Contains(channels.Allowed, channels.IO) {
		_ = client.Close()
		_ = server.Close()
		return ErrRefused
	}
	return run(ctx, client, server, channels, capture, &graphics{io: channels.IO})
}

func run(ctx context.Context, client, server io.ReadWriteCloser, channels Channels, capture Capture, recorded *graphics) error {
	// Set apart from cause: it is reported even when the connection was
	// already ending for another reason.
	var captureFailed atomic.Bool
	record := func(fromClient bool, packet []byte) error {
		// After one failure nothing more is passed on, in either direction.
		if captureFailed.Load() || capture(fromClient, packet) != nil {
			captureFailed.Store(true)
			return ErrCapture
		}
		return nil
	}
	var once sync.Once
	var cause error
	end := func(err error) {
		once.Do(func() {
			if errors.Is(err, ErrRefused) {
				cause = ErrRefused
			}
			_ = client.Close()
			_ = server.Close()
		})
	}
	if len(channels.Allowed) == 0 {
		end(nil)
		return ErrRefused
	}
	stop := context.AfterFunc(ctx, func() { end(nil) })
	defer stop()

	// Both directions write to the client, one whole packet at a time.
	var toClient sync.Mutex
	writeClient := func(b []byte) error {
		toClient.Lock()
		defer toClient.Unlock()
		_, err := client.Write(b)
		return err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := bufio.NewReader(server)
		for {
			pdu, err := readPacket(r)
			if err == nil {
				err = checkServer(pdu)
			}
			if err == nil && recorded != nil {
				err = recorded.server(pdu)
			}
			if err == nil {
				err = record(false, pdu)
			}
			if err == nil {
				err = writeClient(pdu)
			}
			if err != nil {
				end(err)
				return
			}
		}
	}()

	r := bufio.NewReader(client)
	for {
		pdu, err := readPacket(r)
		if err == nil {
			var forward, answer []byte
			forward, answer, err = fromClient(pdu, channels)
			if err == nil && forward != nil && recorded != nil {
				forward, err = recorded.client(forward)
			}
			if err == nil && forward != nil {
				err = record(true, forward)
			}
			if err == nil && forward != nil {
				_, err = server.Write(forward)
			}
			if err == nil && answer != nil {
				err = writeClient(answer)
			}
		}
		if err != nil {
			end(err)
			break
		}
	}
	wg.Wait()
	if captureFailed.Load() {
		return ErrCapture
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return cause
}

// readPacket reads one whole TPKT or fast-path packet. Both length fields are
// at most 16 bits.
func readPacket(r *bufio.Reader) ([]byte, error) {
	head, err := r.Peek(2)
	if err != nil {
		return nil, err
	}
	var size, headerLen int
	switch {
	case head[0] == 3:
		if head, err = r.Peek(4); err != nil {
			return nil, err
		}
		if head[1] != 0 {
			return nil, ErrRefused
		}
		size, headerLen = int(binary.BigEndian.Uint16(head[2:])), mcsAt
	// Fast-path: the action is in the low bits. The high bits mark encryption
	// by standard RDP security, which is never in use.
	case head[0]&0x03 == 0 && head[0]&0xc0 == 0:
		size, headerLen = int(head[1]), 2
		if head[1]&0x80 != 0 {
			if head, err = r.Peek(3); err != nil {
				return nil, err
			}
			size, headerLen = int(head[1]&0x7f)<<8|int(head[2]), 3
		}
	default:
		return nil, ErrRefused
	}
	if size < headerLen {
		return nil, ErrRefused
	}
	pdu := make([]byte, size)
	if _, err := io.ReadFull(r, pdu); err != nil {
		return nil, err
	}
	return pdu, nil
}

// mcs returns the first byte of the MCS PDU of a TPKT packet.
func mcs(pdu []byte) (byte, error) {
	if len(pdu) <= mcsAt || pdu[4] != 0x02 || pdu[5] != 0xf0 || pdu[6] != 0x80 {
		return 0, ErrRefused
	}
	return pdu[mcsAt], nil
}

// fromClient decides what to do with a packet of the client: pass it to the
// server, answer it, both nil to drop it, or refuse it.
func fromClient(pdu []byte, channels Channels) (forward, answer []byte, _ error) {
	if pdu[0] != 3 {
		// Fast-path input carries keys and the pointer, on no channel.
		return pdu, nil, nil
	}
	kind, err := mcs(pdu)
	if err != nil {
		return nil, nil, err
	}
	switch kind {
	case erectDomainRequest, attachUserRequest,
		disconnectUltimatum, disconnectUltimatum + 1, disconnectUltimatum + 2:
		return pdu, nil, nil
	case channelJoinRequest:
		if len(pdu) != channelAt+2 {
			return nil, nil, ErrRefused
		}
		if id := binary.BigEndian.Uint16(pdu[channelAt:]); slices.Contains(channels.Refused, id) {
			// Successful, for the user and channel asked for.
			user, channel := pdu[mcsAt+1:channelAt], pdu[channelAt:]
			answer = []byte{3, 0, 0, 15, 0x02, 0xf0, 0x80, channelJoinConfirm, 0}
			return nil, append(append(append(answer, user...), channel...), channel...), nil
		}
		// The server answers for every other channel.
		return pdu, nil, nil
	case sendDataRequest:
		if len(pdu) < channelAt+2 {
			return nil, nil, ErrRefused
		}
		id := binary.BigEndian.Uint16(pdu[channelAt:])
		switch {
		case slices.Contains(channels.Refused, id):
			return nil, nil, nil
		case slices.Contains(channels.Allowed, id):
			return pdu, nil, nil
		}
		return nil, nil, ErrRefused
	}
	return nil, nil, ErrRefused
}

// checkServer refuses a server redirection, and any MCS PDU a server has no
// reason to send. The whole first byte is compared: a client ignores its low two
// bits, so another value can mean the same to it.
func checkServer(pdu []byte) error {
	if pdu[0] != 3 {
		// Fast-path output carries no redirection.
		return nil
	}
	kind, err := mcs(pdu)
	if err != nil {
		return err
	}
	switch kind {
	case attachUserConfirm, channelJoinConfirm,
		disconnectUltimatum, disconnectUltimatum + 1, disconnectUltimatum + 2:
		return nil
	case sendDataIndication:
	default:
		return ErrRefused
	}
	// Initiator, channel, priority, then a PER length of one or two bytes.
	at := channelAt + 4
	if len(pdu) < at {
		return ErrRefused
	}
	if pdu[at-1]&0x80 != 0 {
		at++
	}
	if len(pdu) < at {
		return ErrRefused
	}
	// Walk the share control PDUs as FreeRDP does: whatever their version, and
	// while more than three bytes remain. Where it would give up, so does the
	// walk. Licensing packets are walked too, since a client that has finished
	// licensing reads one as share control PDUs.
	for data := pdu[at:]; len(data) > 3; {
		size, kind := int(binary.LittleEndian.Uint16(data)), data[2]
		if size == flowControl {
			size = flowControlLen
		}
		// The length is checked first, as a client does: a license request has
		// certificate bytes here whose type can look like a redirection.
		if size < 4 || size > len(data) {
			break
		}
		if kind&0x0f == serverRedirect {
			return ErrRefused
		}
		data = data[size:]
	}
	return nil
}
