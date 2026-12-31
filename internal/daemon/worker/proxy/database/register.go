// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import "github.com/paktek123/hadd/internal/daemon/worker/proxy"

// registered serves the database sessions of this process. Until Configure says
// otherwise, it refuses them while audit events are disabled.
var registered = New(Config{})

// Configure sets what the operator decided for the registered handlers.
func Configure(cfg Config) { registered.allowUnaudited.Store(cfg.AllowUnaudited) }

func init() {
	for name, handler := range map[string]proxy.Handler{
		proxy.PostgresHandlerName: registered.Postgres(),
		proxy.MysqlHandlerName:    registered.MySQL(),
		proxy.MongodbHandlerName:  registered.MongoDB(),
		proxy.RedisHandlerName:    registered.Redis(),
		proxy.MssqlHandlerName:    registered.MSSQL(),
	} {
		if err := proxy.RegisterHandler(name, handler); err != nil {
			panic(err)
		}
	}
}
