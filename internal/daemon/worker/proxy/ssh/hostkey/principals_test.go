// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package hostkey

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostCertWithoutPrincipalsIsRefused(t *testing.T) {
	ca, host := newSigner(t), newSigner(t)
	cb, err := New(Policy{HostCAs: []string{authorized(ca)}})
	require.NoError(t, err)
	cert := hostCert(t, ca, host, nil, time.Now().Add(time.Hour))
	err = cb("target.example.com:22", &net.TCPAddr{}, cert)
	assert.ErrorIs(t, err, ErrHostKeyMismatch)
}
