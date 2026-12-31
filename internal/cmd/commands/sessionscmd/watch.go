// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionscmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/coder/websocket"
	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/sessions"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/paktek123/hadd/internal/termfilter"
	"github.com/posener/complete"
)

var (
	_ cli.Command             = (*WatchCommand)(nil)
	_ cli.CommandAutocomplete = (*WatchCommand)(nil)
)

const (
	dialTimeout = 10 * time.Second
	// readLimit is above the largest piece of output a worker sends.
	readLimit = 64 * 1024
)

// WatchCommand shows the output of another user's live session.
type WatchCommand struct {
	*base.Command

	// Moderate joins the session as its moderator: "hadd sessions moderate".
	Moderate bool

	// Out is where the session output goes. It is standard output when nil.
	Out io.Writer
}

func (c *WatchCommand) Synopsis() string {
	if c.Moderate {
		return "Moderate a live session of another user"
	}
	return "Watch a live session of another user"
}

func (c *WatchCommand) Help() string {
	if c.Moderate {
		return base.WrapForHelpText([]string{
			"Usage: hadd sessions moderate -id <session id> [options]",
			"",
			"  Join another user's live session as its moderator and show its terminal output, without being able to type into it. It needs the \"moderate\" grant action on the session, and the session must be recorded. The watched user is told that someone is watching. Press Ctrl+C to leave. Example:",
			"",
			"    $ hadd sessions moderate -id s_1234567890",
			"",
			"  Leaving does not end the session. To end it, run \"hadd sessions cancel -id <session id>\", which also needs the \"read\" grant action on the session.",
			"",
			"  The output is filtered as for \"hadd sessions watch\".",
			"",
			"  A moderator who falls more than a few seconds behind the session is dropped and no longer counts. A target can be set to need a moderator with \"hadd targets update ssh -require-moderator true\".",
			"",
		}) + c.Flags().Help()
	}
	return base.WrapForHelpText([]string{
		"Usage: hadd sessions watch -id <session id> [options]",
		"",
		"  Show the terminal output of another user's live session, without being able to type into it. It needs the \"observe\" grant action on the session, and the session must be recorded. The watched user is told. Press Ctrl+C to stop. Example:",
		"",
		"    $ hadd sessions watch -id s_1234567890",
		"",
		"  The watched user writes the output, so only text, colors, cursor movement and screen editing reach your terminal. Everything else is removed, so some full screen programs may not look exactly as they do to the user.",
		"",
		"  Only sessions of ssh targets that record them can be watched.",
		"",
	}) + c.Flags().Help()
}

func (c *WatchCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient)
	f := set.NewFlagSet("Command Options")
	f.StringVar(&base.StringVar{
		Name:   "id",
		Target: &c.FlagId,
		Usage:  "ID of the session.",
	})
	return set
}

func (c *WatchCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

func (c *WatchCommand) AutocompleteFlags() complete.Flags { return c.Flags().Completions() }

func (c *WatchCommand) Run(args []string) int {
	if err := c.Flags().Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}
	if c.FlagId == "" {
		c.PrintCliError(errors.New("ID is required but not passed in via -id"))
		return base.CommandUserError
	}
	client, err := c.Client()
	if c.WrapperCleanupFunc != nil {
		defer func() {
			if err := c.WrapperCleanupFunc(); err != nil {
				c.PrintCliError(fmt.Errorf("Error cleaning kms wrapper: %w", err))
			}
		}()
	}
	if err != nil {
		c.PrintCliError(fmt.Errorf("Error creating API client: %w", err))
		return base.CommandCliError
	}
	ask, doing := sessions.NewClient(client).Observe, "watch"
	if c.Moderate {
		ask, doing = sessions.NewClient(client).Moderate, "moderate"
	}
	ticket, err := ask(c.Context, c.FlagId)
	if err != nil {
		if apiErr := api.AsServerError(err); apiErr != nil {
			c.PrintApiError(apiErr, fmt.Sprintf("Error from controller when asking to %s the session", doing))
			return base.CommandApiError
		}
		c.PrintCliError(fmt.Errorf("Error asking to %s the session: %w", doing, err))
		return base.CommandCliError
	}

	out := c.Out
	if out == nil {
		out = os.Stdout
	}
	reason, err := Watch(c.Context, ticket.Item, out)
	if err != nil {
		c.PrintCliError(err)
		return base.CommandCliError
	}
	// The notice goes to standard error, so that standard output holds session
	// output only.
	switch reason {
	case observation.ReasonLeft:
	case observation.ReasonSessionEnded:
		c.UI.Warn("\nThe session ended.")
	default:
		c.UI.Error(fmt.Sprintf("\nWatching stopped: %s.", reason))
		return base.CommandCliError
	}
	return base.CommandSuccess
}

// Watch connects to a worker named by the ticket and copies the output of the
// session to out, filtered for a terminal, until it stops. It returns why. The
// error is not nil when no worker could be reached or out failed.
func Watch(ctx context.Context, ticket *sessions.ObservationTicket, out io.Writer) (observation.Reason, error) {
	if ticket == nil || ticket.SessionId == "" || ticket.ObservationToken == "" || len(ticket.WorkerAddresses) == 0 {
		return observation.ReasonNone, errors.New("the controller did not say how to watch the session")
	}
	cert, err := x509.ParseCertificate(ticket.Certificate)
	if err != nil {
		return observation.ReasonNone, errors.New("the controller sent no usable session certificate")
	}
	// Only the certificate of the session is trusted.
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	transport := &http.Transport{
		// The handshake is done here: a websocket request through
		// http.Transport drops the protocol names of TLSClientConfig.
		DialTLSContext: (&tls.Dialer{Config: &tls.Config{
			RootCAs:    roots,
			ServerName: ticket.SessionId,
			NextProtos: []string{observe.ALPN, "http/1.1"},
			MinVersion: tls.VersionTLS13,
		}}).DialContext,
		DisableKeepAlives: true,
	}
	dial := func(addr string) (*websocket.Conn, error) {
		dctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		conn, resp, err := websocket.Dial(dctx, "wss://"+addr+observe.Path, &websocket.DialOptions{
			HTTPClient:   &http.Client{Transport: transport},
			Subprotocols: []string{observe.ALPN},
		})
		if resp != nil && resp.Body != nil && err != nil {
			_ = resp.Body.Close()
		}
		return conn, err
	}

	var conn *websocket.Conn
	for _, addr := range ticket.WorkerAddresses {
		if conn, err = dial(addr); err == nil {
			break
		}
	}
	switch {
	case ctx.Err() != nil:
		return observation.ReasonLeft, nil
	case err != nil:
		return observation.ReasonNone, fmt.Errorf("could not reach a worker serving the session: %w", err)
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(readLimit)
	if err := conn.Write(ctx, websocket.MessageText, []byte(ticket.ObservationToken)); err != nil {
		return observation.ReasonNone, fmt.Errorf("could not send the token to the worker: %w", err)
	}

	filtered := termfilter.New(out)
	// However watching ends, what the session changed is put back.
	defer func() { _ = filtered.Restore() }()
	for {
		_, p, err := conn.Read(ctx)
		if err != nil {
			var closed websocket.CloseError
			switch {
			case ctx.Err() != nil:
				return observation.ReasonLeft, nil
			case errors.As(err, &closed) && closed.Code == websocket.StatusNormalClosure:
				// Only known reasons are printed: the text is from the worker.
				if reason := observation.Reason(closed.Reason); reason.Known() && reason != observation.ReasonNone {
					return reason, nil
				}
			}
			return observation.ReasonWorkerLost, nil
		}
		if _, err := filtered.Write(p); err != nil {
			return observation.ReasonNone, fmt.Errorf("could not write the output: %w", err)
		}
	}
}
