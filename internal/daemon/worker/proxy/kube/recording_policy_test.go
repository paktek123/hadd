// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/paktek123/hadd/internal/bsr/kube/streamrec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func streamRequest(method, target, upgrade string, protocols ...string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	if upgrade != "" {
		r.Header.Set("Upgrade", upgrade)
	}
	for _, p := range protocols {
		r.Header.Add("Sec-WebSocket-Protocol", p)
	}
	return r
}

func TestRecordedStream(t *testing.T) {
	const pod = "/api/v1/namespaces/n/pods/p"
	const v5 = streamrec.SubprotocolV5

	c, err := RecordedStream(streamRequest(http.MethodGet, pod+"/exec?command=sh&command=-c&container=app&tty=true", "websocket", v5+", "+streamrec.SubprotocolV4))
	require.NoError(t, err)
	assert.Equal(t, &streamrec.Config{Kind: "exec", Command: []string{"sh", "-c"}, Container: "app", TTY: true}, c)

	c, err = RecordedStream(streamRequest(http.MethodGet, pod+"/attach", "websocket", v5))
	require.NoError(t, err)
	assert.Equal(t, &streamrec.Config{Kind: "attach"}, c)

	for query, tty := range map[string]bool{"": false, "&tty=false": false, "&tty=FALSE": false, "&tty=0": false, "&tty=1": true, "&tty=": true, "&tty=yes": true} {
		c, err = RecordedStream(streamRequest(http.MethodGet, pod+"/exec?command=sh"+query, "websocket", v5))
		require.NoError(t, err)
		assert.Equal(t, tty, c.TTY, query)
	}

	for _, ok := range []*http.Request{
		streamRequest(http.MethodGet, pod+"/log?follow=true", ""),
		streamRequest(http.MethodGet, "/api/v1/namespaces/n/pods?watch=true", ""),
		streamRequest(http.MethodGet, "/version", ""),
	} {
		c, err := RecordedStream(ok)
		assert.NoError(t, err, ok.URL)
		assert.Nil(t, c, ok.URL)
	}

	for name, bad := range map[string]*http.Request{
		"spdy":                 streamRequest(http.MethodPost, pod+"/exec?command=sh", "SPDY/3.1"),
		"exec without upgrade": streamRequest(http.MethodPost, pod+"/exec?command=sh", ""),
		"exec by post":         streamRequest(http.MethodPost, pod+"/exec?command=sh", "websocket", v5),
		"no subprotocol":       streamRequest(http.MethodGet, pod+"/exec?command=sh", "websocket"),
		"unknown protocol":     streamRequest(http.MethodGet, pod+"/exec?command=sh", "websocket", v5+",channel.k8s.io"),
		"no command":           streamRequest(http.MethodGet, pod+"/exec", "websocket", v5),
		"two tty values":       streamRequest(http.MethodGet, pod+"/exec?command=sh&tty=false&tty=true", "websocket", v5),
		"port forward":         streamRequest(http.MethodGet, pod+"/portforward", "websocket", v5),
		"port forward post":    streamRequest(http.MethodPost, pod+"/portforward", ""),
		"pod proxy":            streamRequest(http.MethodGet, pod+"/proxy/x", ""),
		"node proxy":           streamRequest(http.MethodGet, "/api/v1/nodes/n/proxy/run", ""),
		"service proxy":        streamRequest(http.MethodGet, "/api/v1/namespaces/n/services/s/proxy", ""),
		"upgrade elsewhere":    streamRequest(http.MethodGet, "/api/v1/namespaces/n/pods?watch=true", "websocket", v5),
		"dot segments":         streamRequest(http.MethodGet, pod+"/../p/exec", "websocket", v5),
	} {
		c, err := RecordedStream(bad)
		assert.ErrorIs(t, err, errUnrecordable, name)
		assert.Nil(t, c, name)
	}
}
