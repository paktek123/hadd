// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
)

// httpBrowserStyle opens the local listener in the user's browser. There is no
// client process to wait for, so the proxy runs until the session ends.
const httpBrowserStyle = "browser"

func (c *Command) httpInBrowser() bool {
	return c.Func == "http" && strings.EqualFold(c.flagHttpStyle, httpBrowserStyle)
}

// checkHttpBrowserFlags refuses flags that a browser can not be given, so that
// none of them is silently ignored.
func (c *Command) checkHttpBrowserFlags(clientArgs []string) error {
	switch {
	case c.flagExec != "":
		return errors.New("-exec can not be used with -style browser")
	case c.flagHttpHost != "":
		return errors.New("-host can not be used with -style browser")
	case c.flagHttpMethod != "":
		return errors.New("-method can not be used with -style browser")
	case len(clientArgs) > 0:
		return errors.New("Client arguments can not be used with -style browser")
	case c.flagHttpScheme != "" && c.flagHttpScheme != "http" && c.flagHttpScheme != "https":
		return errors.New("-scheme must be http or https with -style browser")
	}
	return nil
}

// browserURL is the address of the local listener as a browser opens it.
func (h *httpFlags) browserURL(listenerAddr string) (string, error) {
	raw := h.flagHttpScheme + "://" + listenerAddr
	if h.flagHttpPath != "" {
		raw += "/" + strings.TrimPrefix(h.flagHttpPath, "/")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("error building the listener URL: %w", err)
	}
	// String escapes what the opener could otherwise split, such as a space.
	return u.String(), nil
}

// browserCommand is the program that opens target with the default browser of
// the operating system. No shell takes part, so target stays one argument.
func browserCommand(goos, target string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", []string{target}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", target}
	default:
		return "xdg-open", []string{target}
	}
}

// openBrowser reports a failure and carries on: the listener keeps running and
// the user can open the URL by hand.
func (c *Command) openBrowser(listenerAddr string) {
	target, err := c.browserURL(listenerAddr)
	if err != nil {
		c.PrintCliError(err)
		return
	}
	// Standard error, so that -format json output stays machine readable.
	c.UI.Warn("Opening " + target)
	name, args := browserCommand(runtime.GOOS, target)
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		c.PrintCliError(fmt.Errorf("Could not open a browser, open the URL yourself: %w", err))
		return
	}
	go func() {
		if err := cmd.Wait(); err != nil {
			c.PrintCliError(fmt.Errorf("Could not open a browser, open the URL yourself: %w", err))
		}
	}()
}
