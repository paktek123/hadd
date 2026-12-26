// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"net/mail"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/notify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An IPv6 controller address is written as a domain literal in Message-ID.
func TestBuildEmailMessageIPv6MessageID(t *testing.T) {
	p := testEmailParams
	p.ControllerAddr = "https://[2001:db8::1]:9200"
	out, err := BuildEmailMessage(p, notify.KindApproved, testEmailID, testEmailTime)
	require.NoError(t, err)
	m, err := mail.ReadMessage(strings.NewReader(string(out)))
	require.NoError(t, err)
	assert.Contains(t, m.Header.Get("Message-ID"), "@[IPv6:2001:db8::1]>")
}
