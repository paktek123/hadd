// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handshake

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/mcsconnect"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/negotiation"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/relay"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRealClient shows whether a real RDP client accepts the client leg the
// handshake gives it: TLS without Network Level Authentication. It runs in the
// rdp-client-e2e workflow, which provides a FreeRDP client, a display and an
// xrdp server, and is skipped elsewhere.
//
// xrdp has no Network Level Authentication, so the server leg here is a plain
// TLS stand-in and not the one Open makes. Nothing is checked about signing in.
func TestRealClient(t *testing.T) {
	client, server := os.Getenv("HADD_RDP_E2E_CLIENT"), os.Getenv("HADD_RDP_E2E_SERVER")
	if client == "" || server == "" {
		t.Skip("HADD_RDP_E2E_CLIENT and HADD_RDP_E2E_SERVER are not set")
	}
	cases := []struct {
		name string
		args []string
		// completes is whether the client should finish connecting.
		completes bool
	}{
		{name: "client default security", completes: true},
		{name: "client limited to tls", args: []string{"/sec:tls"}, completes: true},
		// A control: a client that insists on NLA is not let through.
		{name: "client limited to nla", args: []string{"/sec:nla"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()

			// Buffered so that a client which connects again cannot block.
			results := make(chan clientLeg, 16)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						serveClient(ctx, conn, server, testOptions(t).ClientCertificate, results)
					}()
				}
			}()

			args := append([]string{
				"/v:" + ln.Addr().String(), "/u:hadd", "/p:placeholder", "/cert:ignore", "/size:800x600",
			}, tc.args...)
			var out bytes.Buffer
			cmd := exec.CommandContext(ctx, client, args...)
			cmd.Stdout, cmd.Stderr = &out, &out
			require.NoError(t, cmd.Start())
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()

			var got clientLeg
			select {
			case got = <-results:
			case err := <-exited:
				exited <- err
				select {
				case got = <-results:
				case <-time.After(2 * time.Second):
					got.stage = "the client exited first"
				}
			case <-ctx.Done():
				got.stage = "timed out"
			}
			cancel()
			<-exited
			_ = ln.Close()
			wg.Wait()

			t.Logf("client offered protocols %#x, removed channels %v, joins answered %d, reached: %s",
				got.offered, got.removed, got.joins, got.stage)
			if tc.completes != got.completed() || testing.Verbose() {
				lines := strings.Split(out.String(), "\n")
				t.Log("client output:\n" + strings.Join(lines[max(0, len(lines)-60):], "\n"))
			}
			assert.Equal(t, tc.completes, got.completed())
		})
	}
}

const stageDone = "the client finished the connection sequence"

type clientLeg struct {
	offered uint32
	stage   string
	// removed are the channels the client asked for and did not get, and
	// joins how many of them it then asked to join.
	removed []string
	joins   int
}

func (c clientLeg) completed() bool { return c.stage == stageDone }

// serveClient runs the client leg for one connection, joined to an xrdp server
// over TLS, and reports how far the client got.
func serveClient(ctx context.Context, conn net.Conn, server string, cert tls.Certificate, results chan<- clientLeg) {
	defer conn.Close()
	leg := clientLeg{stage: "connection request"}
	report := func() {
		select {
		case results <- leg:
		default:
		}
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	req, err := negotiation.ReadRequest(conn)
	if err != nil {
		report()
		return
	}
	leg.offered = req.Protocols

	upstream, err := (&net.Dialer{}).DialContext(ctx, "tcp", server)
	if err != nil {
		leg.stage = "server not reachable"
		report()
		return
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(deadline)
	// The server is asked for what negotiation.Connect asks for, TLS or NLA.
	// xrdp then selects TLS.
	request := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(request[15:], negotiation.ProtocolSSL|negotiation.ProtocolHybrid)
	if _, err := upstream.Write(request); err != nil {
		leg.stage = "server negotiation"
		report()
		return
	}
	confirm, err := readTPKT(upstream)
	if err != nil || len(confirm) != 19 || binary.LittleEndian.Uint32(confirm[15:]) != negotiation.ProtocolSSL || confirm[11] != 2 {
		leg.stage = "server negotiation"
		report()
		return
	}
	// The xrdp server in the test job has a self-signed certificate.
	upstreamTLS := tls.Client(upstream, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test server
	if err := upstreamTLS.HandshakeContext(ctx); err != nil {
		leg.stage = "server tls"
		report()
		return
	}

	leg.stage = "answering the client"
	clientTLS, err := answer(ctx, req, conn, cert)
	if err != nil {
		report()
		return
	}
	leg.stage = "client tls done"
	initial, err := readTPKT(clientTLS)
	if err != nil {
		report()
		return
	}
	// As in Open, no static channel is kept.
	rewritten, err := mcsconnect.Rewrite(initial, negotiation.ProtocolSSL)
	if err != nil {
		leg.stage = "connect initial not understood"
		report()
		return
	}
	var kept []bool
	if rewritten.Channels != nil {
		kept = rewritten.Channels.Kept
		leg.removed = rewritten.Channels.Removed
	}
	if _, err := upstreamTLS.Write(rewritten.PDU); err != nil {
		leg.stage = "server write"
		report()
		return
	}
	reply, err := readTPKT(upstreamTLS)
	if err != nil {
		leg.stage = "no connect response"
		report()
		return
	}
	response, err := mcsconnect.RewriteResponse(reply, req.Protocols, kept)
	if err != nil {
		leg.stage = "connect response not understood"
		report()
		return
	}
	if _, err := clientTLS.Write(response.PDU); err != nil {
		leg.stage = "client write"
		report()
		return
	}
	leg.stage = "connect initial passed on"

	allowed := []uint16{response.IOChannel}
	if response.MessageChannel != 0 {
		allowed = append(allowed, response.MessageChannel)
	}
	relayCtx, done := context.WithCancel(ctx)
	defer done()
	watched := &watchedServer{Conn: upstreamTLS, done: done}
	// Relayed as a recorded connection is, so that the client's real client info
	// and Confirm Active PDUs are the ones rewritten.
	err = relay.RunCaptured(relayCtx, &watchedClient{Conn: clientTLS, refused: response.Refused, joins: &leg.joins}, watched,
		relay.Channels{Allowed: allowed, Refused: response.Refused, IO: response.IOChannel}, watched.capture)
	switch {
	case watched.finished:
		leg.stage = stageDone
	case errors.Is(err, relay.ErrRefused):
		leg.stage = "the relay refused a packet"
	}
	report()
}

// watchedServer sees each packet the relay passes to the server, and ends the
// relay at the last one of the connection sequence.
type watchedServer struct {
	*tls.Conn
	finished bool
	done     context.CancelFunc
	// connected is set by the client's Font List.
	connected atomic.Bool
}

// capture ends the relay at the first bitmap the server sends once the client
// is connected, which shows that it was let through.
func (w *watchedServer) capture(fromClient bool, packet []byte) error {
	if !fromClient && w.connected.Load() && isBitmap(packet) {
		w.finished = true
		w.done()
	}
	return nil
}

// isBitmap reports whether pdu is a bitmap update of the server, fast-path or
// slow-path.
func isBitmap(pdu []byte) bool {
	if len(pdu) < 3 {
		return false
	}
	if pdu[0] != 3 {
		at := 2
		if pdu[1]&0x80 != 0 {
			at = 3
		}
		return len(pdu) > at && pdu[at]&0x0f == 0x01
	}
	// An MCS send data indication with a share data PDU of an update.
	const lengthAt = 13
	if len(pdu) <= lengthAt || pdu[7] != 0x68 {
		return false
	}
	at := lengthAt + 1
	if pdu[lengthAt]&0x80 != 0 {
		at++
	}
	return len(pdu) > at+19 && pdu[at+2]&0x0f == 0x07 && pdu[at+14] == 0x02 && pdu[at+18] == 0x01
}

func (w *watchedServer) Write(b []byte) (int, error) {
	n, err := w.Conn.Write(b)
	if err == nil && len(b) > 0 && b[0] == 3 && isFontList(b) {
		w.connected.Store(true)
	}
	return n, err
}

// watchedClient counts the joins of refused channels the relay answers.
type watchedClient struct {
	*tls.Conn
	refused []uint16
	joins   *int
}

func (w *watchedClient) Write(b []byte) (int, error) {
	// A successful channel join confirm, for one of the refused channels.
	if len(b) == 15 && b[0] == 3 && b[7] == 0x3e && slices.Contains(w.refused, binary.BigEndian.Uint16(b[13:])) {
		*w.joins++
	}
	return w.Conn.Write(b)
}

// isFontList reports whether pdu is the client's Font List PDU, the last step
// of the connection sequence (MS-RDPBCGR 2.2.1.18). A client sends it only
// after licensing and the capability exchange.
func isFontList(pdu []byte) bool {
	// TPKT, X.224 data, then an MCS send data request: choice, initiator,
	// channel, priority and a PER length.
	const lengthAt = 13
	if len(pdu) <= lengthAt || pdu[7] != 0x64 {
		return false
	}
	at := lengthAt + 1
	if pdu[lengthAt]&0x80 != 0 {
		at++
	}
	// Share control header, share data header, then pduType2.
	const pduType2At = 14
	return len(pdu) > at+pduType2At && pdu[at+2]&0x0f == 0x07 && pdu[at+pduType2At] == 0x27
}

func TestIsFontList(t *testing.T) {
	t.Parallel()
	share := make([]byte, 26)
	share[2], share[14] = 0x17, 0x27
	pdu := append([]byte{3, 0, 0, 0, 2, 0xf0, 0x80, 0x64, 0, 6, 3, 0xeb, 0x70, byte(len(share))}, share...)
	assert.True(t, isFontList(pdu))
	pdu[len(pdu)-len(share)+14] = 0x14
	assert.False(t, isFontList(pdu))
	assert.False(t, isFontList(pdu[:10]))
}
