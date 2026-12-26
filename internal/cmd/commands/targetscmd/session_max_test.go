// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// A duration outside 1s..MaxUint32s used to wrap around to another lifetime.
func TestSessionMaxSecondsRange(t *testing.T) {
	for in, ok := range map[string]bool{"-1h": false, "500ms": false, "1193047h": false, "1h": true, "3600": true} {
		var opts []targets.Option
		ssh := &SshCommand{Command: base.NewCommand(cli.NewMockUi())}
		ssh.flagSessionMaxSeconds = in
		assert.Equal(t, ok, extraSshFlagsHandlingFuncImpl(ssh, nil, &opts), "ssh %s", in)
		tcp := &TcpCommand{Command: base.NewCommand(cli.NewMockUi())}
		tcp.flagSessionMaxSeconds = in
		assert.Equal(t, ok, extraTcpFlagsHandlingFuncImpl(tcp, nil, &opts), "tcp %s", in)
		rdp := &RdpCommand{Command: base.NewCommand(cli.NewMockUi())}
		rdp.flagSessionMaxSeconds = in
		assert.Equal(t, ok, extraRdpFlagsHandlingFuncImpl(rdp, nil, &opts), "rdp %s", in)
	}
}
