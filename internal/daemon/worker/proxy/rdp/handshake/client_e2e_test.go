// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handshake

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/mcsconnect"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/negotiation"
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

			t.Logf("client offered protocols %#x, reached: %s", got.offered, got.stage)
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
	// The server is asked for what the client asked for, so that the list it
	// echoes back to the client matches. xrdp then selects TLS.
	request := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(request[15:], req.Protocols)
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
	// The channels a FreeRDP client asks for are kept here: the reply that
	// would mark removed channels as refused is not written yet.
	rewritten, err := mcsconnect.Rewrite(initial, negotiation.ProtocolSSL, "rdpdr", "rdpsnd", "cliprdr", "drdynvc")
	if err != nil {
		leg.stage = "connect initial not understood"
		report()
		return
	}
	if rewritten.Channels != nil && len(rewritten.Channels.Removed) > 0 {
		leg.stage = "client asked for channels " + strings.Join(rewritten.Channels.Removed, ",")
		report()
		return
	}
	if _, err := upstreamTLS.Write(rewritten.PDU); err != nil {
		leg.stage = "server write"
		report()
		return
	}
	leg.stage = "connect initial passed on"

	down := make(chan struct{})
	go func() {
		defer close(down)
		_, _ = io.Copy(clientTLS, upstreamTLS)
		_ = conn.Close()
	}()
	// Until it has finished connecting, a client sends only TPKT packets.
	for {
		pdu, err := readTPKT(clientTLS)
		if err != nil {
			break
		}
		if _, err := upstreamTLS.Write(pdu); err != nil {
			break
		}
		if isFontList(pdu) {
			leg.stage = stageDone
			break
		}
	}
	report()
	_ = upstream.Close()
	<-down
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
