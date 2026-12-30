// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/cluster/handlers"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

func init() {
	controllerRegisterUpstreamMessageHandlerFunctions = append(controllerRegisterUpstreamMessageHandlerFunctions,
		func(ctx context.Context, c *Controller) error {
			h, err := handlers.NewRecordingRegistrationHandler(ctx, db.New(c.conf.Database), c.ServersRepoFn)
			if err != nil {
				return err
			}
			if err := handlers.RegisterUpstreamMessageHandler(ctx, pbs.MsgType_MSG_TYPE_REGISTER_SESSION_RECORDING, h); err != nil {
				return err
			}
			completion, err := handlers.NewRecordingCompletionHandler(ctx, db.New(c.conf.Database), c.ServersRepoFn)
			if err != nil {
				return err
			}
			return handlers.RegisterUpstreamMessageHandler(ctx, pbs.MsgType_MSG_TYPE_COMPLETE_SESSION_RECORDING, completion)
		})
}
