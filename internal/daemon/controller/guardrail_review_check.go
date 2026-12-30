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
			rw := db.New(c.conf.Database)
			h, err := handlers.NewGuardrailReviewCheckHandler(ctx, rw, rw, c.ServersRepoFn, c.kms)
			if err != nil {
				return err
			}
			return handlers.RegisterUpstreamMessageHandler(ctx, pbs.MsgType_MSG_TYPE_CHECK_GUARDRAIL_REVIEW, h)
		})
}
