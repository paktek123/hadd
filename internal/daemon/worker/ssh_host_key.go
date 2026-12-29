// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/hostkey"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/types/known/anypb"
)

// sshHostKeyFor returns a new client-facing host key when the session input is
// one the ssh handler terminates, and nil for every other session.
func sshHostKeyFor(ctx context.Context, pc *anypb.Any) (*hostkey.Key, error) {
	if pc == nil || (!pc.MessageIs(&pbs.SshSessionInput{}) && !pc.MessageIs(&pbs.SshRunbookSessionInput{})) {
		return nil, nil
	}
	return hostkey.Generate(ctx)
}
