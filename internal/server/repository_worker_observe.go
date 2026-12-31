// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/session/observation"
)

// setWorkerObserveWebAddress stores the address that web browsers use for a
// worker. An empty address, or one that is not a host and port, removes it: a
// browser is never given an address that was not checked.
func setWorkerObserveWebAddress(ctx context.Context, w db.Writer, workerId, address string) error {
	const op = "server.setWorkerObserveWebAddress"
	if !observation.ValidWebAddress(address) {
		if _, err := w.Exec(ctx, `delete from server_worker_observe_address where worker_id = ?`, []any{workerId}); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		return nil
	}
	if _, err := w.Exec(ctx, `
insert into server_worker_observe_address (worker_id, address) values (?, ?)
on conflict (worker_id) do update set address = excluded.address`, []any{workerId, address}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
