// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/cluster/handlers"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook/runrequest"
)

func init() {
	controllerRegisterUpstreamMessageHandlerFunctions = append(controllerRegisterUpstreamMessageHandlerFunctions,
		func(ctx context.Context, c *Controller) error {
			rw := db.New(c.conf.Database)
			runs, err := runrequest.NewFinisher(rw, rw, runbookRunAuditEmitter{enabled: auditEnabled, write: writeFeatureAudit})
			if err != nil {
				return err
			}
			h, err := handlers.NewRunbookResultHandler(ctx, runs, c.ServersRepoFn)
			if err != nil {
				return err
			}
			return handlers.RegisterUpstreamMessageHandler(ctx, pbs.MsgType_MSG_TYPE_REPORT_RUNBOOK_RESULT, h)
		})
}
