// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"errors"
	"net/http"
	"strings"

	"github.com/paktek123/hadd/internal/bsr/kube/streamrec"
)

var errUnrecordable = errors.New("this request cannot be recorded, which the target requires")

// RecordedStream applies the rules of a target that records sessions
// (docs/rfc/kubernetes-recording.md, "Other streams") to a request that the
// other rules of an injected target have already allowed. The worker does not
// call it yet.
//
// It returns the request fields of the recording of an exec or attach stream,
// for which the caller sets the channel id, the masking and the subprotocol
// the API server selected. It returns nil and no error for a request that
// opens no stream and may be forwarded, such as a read of logs. Everything
// else that would open a stream is refused: port-forward, proxy subresources,
// SPDY and every other upgrade.
func RecordedStream(r *http.Request) (*streamrec.Config, error) {
	res, isResource, err := classify(r)
	if err != nil {
		return nil, errUnrecordable
	}
	upgrades := r.Header.Values("Upgrade")
	pod := isResource && res.group == "" && res.resource == "pods"
	switch {
	case isResource && (res.subresource == "proxy" || res.subresource == "portforward"):
		return nil, errUnrecordable
	case !pod || (res.subresource != "exec" && res.subresource != "attach"):
		if len(upgrades) != 0 {
			return nil, errUnrecordable
		}
		return nil, nil
	}
	if len(upgrades) != 1 || !strings.EqualFold(strings.TrimSpace(upgrades[0]), "websocket") ||
		r.Method != http.MethodGet || !offersChannelProtocol(r) {
		return nil, errUnrecordable
	}
	query := r.URL.Query()
	// The API server reads the first value. More than one is refused, so that
	// the recording cannot say something else than what ran.
	if len(query["tty"]) > 1 || len(query["container"]) > 1 {
		return nil, errUnrecordable
	}
	// As the API server reads a boolean: anything but "false" and "0" is true.
	v := query.Get("tty")
	c := &streamrec.Config{
		Kind:      res.subresource,
		Container: query.Get("container"),
		TTY:       query.Has("tty") && v != "0" && !strings.EqualFold(v, "false"),
	}
	if res.subresource == "exec" {
		if len(query["command"]) == 0 {
			return nil, errUnrecordable
		}
		c.Command = query["command"]
	}
	return c, nil
}

// offersChannelProtocol reports whether every WebSocket subprotocol the client
// offers is one whose messages can be read.
func offersChannelProtocol(r *http.Request) bool {
	var offered int
	for _, header := range r.Header.Values("Sec-WebSocket-Protocol") {
		for p := range strings.SplitSeq(header, ",") {
			switch strings.TrimSpace(p) {
			case streamrec.SubprotocolV4, streamrec.SubprotocolV5:
				offered++
			default:
				return false
			}
		}
	}
	return offered > 0
}
