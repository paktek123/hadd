// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"fmt"
	"net/mail"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/notify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildEmailMessageFoldsRecipients(t *testing.T) {
	p := testEmailParams
	p.To = nil
	for i := range 10 {
		p.To = append(p.To, fmt.Sprintf("%s%d@%s.example.com", strings.Repeat("a", 50), i, strings.Repeat("b", 50)))
	}
	out, err := BuildEmailMessage(p, notify.KindApproved, testEmailID, testEmailTime)
	require.NoError(t, err)
	for _, line := range strings.Split(string(out), "\r\n") {
		assert.LessOrEqual(t, len(line), 998)
	}
	m, err := mail.ReadMessage(strings.NewReader(string(out)))
	require.NoError(t, err)
	to, err := m.Header.AddressList("To")
	require.NoError(t, err)
	assert.Len(t, to, 10)
}
