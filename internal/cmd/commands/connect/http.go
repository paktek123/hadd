// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package connect

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

const (
	httpSynopsis = "Authorize a session against a target and invoke an HTTP client to connect"

	// httpTargetType is the session type of an http target.
	httpTargetType = "http"
)

func httpOptions(c *Command, set *base.FlagSets) {
	f := set.NewFlagSet("HTTP Options")

	f.StringVar(&base.StringVar{
		Name:       "style",
		Target:     &c.flagHttpStyle,
		EnvVar:     "HADD_CONNECT_HTTP_STYLE",
		Completion: complete.PredictSet("curl", httpBrowserStyle),
		Default:    "curl",
		Usage:      `Specifies how the CLI will attempt to invoke an HTTP client. This will also set a suitable default for -exec if a value was not specified. Currently-understood values are "curl" and "browser". "browser" opens the local listener in the default browser and keeps the proxy running; it can not be used with -exec, -host or -method. With the https scheme the browser warns about the certificate, since it connects to a loopback address.`,
	})

	f.StringVar(&base.StringVar{
		Name:       "host",
		Target:     &c.flagHttpHost,
		EnvVar:     "HADD_CONNECT_HTTP_HOST",
		Completion: complete.PredictNothing,
		Usage:      `Specifies the host value to use, overriding the endpoint address from the session information. The specified hostname will be passed through to the client (if supported) for use in the Host header and TLS SNI value. Not accepted for an "http" target.`,
	})

	f.StringVar(&base.StringVar{
		Name:       "path",
		Target:     &c.flagHttpPath,
		EnvVar:     "HADD_CONNECT_HTTP_PATH",
		Completion: complete.PredictNothing,
		Usage:      `Specifies a path that will be appended to the generated URL.`,
	})

	f.StringVar(&base.StringVar{
		Name:       "method",
		Target:     &c.flagHttpMethod,
		EnvVar:     "HADD_CONNECT_HTTP_METHOD",
		Completion: complete.PredictNothing,
		Usage:      `Specifies the method to use. If not set, will use the client's default.`,
	})

	f.StringVar(&base.StringVar{
		Name:       "scheme",
		Target:     &c.flagHttpScheme,
		EnvVar:     "HADD_CONNECT_HTTP_SCHEME",
		Completion: complete.PredictNothing,
		Usage:      `Specifies the scheme to use. Defaults to "https". For an "http" target it defaults to "http" and nothing else is accepted, since the local listener speaks plain HTTP and the worker connects to the application.`,
	})
}

type httpFlags struct {
	flagHttpStyle  string
	flagHttpHost   string
	flagHttpPath   string
	flagHttpMethod string
	flagHttpScheme string
}

func (h *httpFlags) defaultExec() string {
	return strings.ToLower(h.flagHttpStyle)
}

func (h *httpFlags) buildArgs(c *Command, port, ip, addr string) ([]string, error) {
	var args []string
	host := h.flagHttpHost
	// The worker of an http target answers only requests addressed to the
	// loopback listener, so the application's host is never sent to it.
	if host == "" && c.sessInfo.Endpoint != "" && c.sessInfo.Type != httpTargetType {
		hostUrl := c.sessInfo.Endpoint
		u, err := url.Parse(hostUrl)
		if err != nil {
			return nil, fmt.Errorf("error parsing endpoint URL: %w", err)
		}
		host = u.Hostname()
	}
	switch h.flagHttpStyle {
	case "curl":
		if h.flagHttpMethod != "" {
			args = append(args, "-X", h.flagHttpMethod)
		}
		if c.sessInfo.Type == httpTargetType {
			// The URL is the local listener. An HTTP proxy named in the
			// environment would be asked for its own loopback instead.
			args = append(args, "--noproxy", "*")
		}
		var uri string
		if host != "" {
			host = strings.TrimSuffix(host, "/")
			args = append(args, "-H", fmt.Sprintf("Host: %s", host))
			switch port == "" {
			case false:
				args = append(args, "--resolve", fmt.Sprintf("%s:%s:%s", host, port, ip))
				uri = fmt.Sprintf("%s://%s:%s", h.flagHttpScheme, host, port)
			default:
				args = append(args, "--resolve", fmt.Sprintf("%s:%s", host, ip))
				uri = fmt.Sprintf("%s://%s", h.flagHttpScheme, host)
			}
		} else {
			uri = fmt.Sprintf("%s://%s", h.flagHttpScheme, addr)
		}
		if h.flagHttpPath != "" {
			uri = fmt.Sprintf("%s/%s", uri, strings.TrimPrefix(h.flagHttpPath, "/"))
		}
		args = append(args, uri)
	}
	return args, nil
}

// resolveHttpScheme settles the scheme once the type of the session is known. A
// session of an http target is served by the worker as HTTP on the loopback
// listener, so flags that could only get every request refused are an error.
func (c *Command) resolveHttpScheme(listenAddr netip.Addr) error {
	switch {
	case c.Func != "http":
		return nil
	case c.sessInfo.Type != httpTargetType:
		if c.flagHttpScheme == "" {
			c.flagHttpScheme = "https"
		}
		return nil
	case c.flagHttpScheme != "" && c.flagHttpScheme != "http":
		return errors.New(`-scheme must be "http" or unset for an http target: the local listener speaks plain HTTP`)
	case c.flagHttpHost != "":
		return errors.New("-host can not be used with an http target, whose configuration names the application")
	case !listenAddr.IsLoopback():
		return errors.New("-listen-addr must be a loopback address for an http target")
	}
	c.flagHttpScheme = "http"
	return nil
}
