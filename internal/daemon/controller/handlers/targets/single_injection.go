// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/target"
)

// checkSingleInjectedSource refuses to leave a target with more than one
// injected credential source when its sessions are refused with more than one.
// ids are the injected sources the target would have afterwards. ssh targets
// are checked by checkSshInjectedSources.
func checkSingleInjectedSource(t target.Target, ids []string) error {
	switch t.GetType().String() {
	case "http", "kubernetes", "mongodb", "mssql", "mysql", "postgres", "rdp", "redis":
	default:
		return nil
	}
	if len(ids) <= 1 {
		return nil
	}
	return handlers.InvalidArgumentErrorf("Errors in provided fields.", map[string]string{
		"injected_application_credential_source_ids": "Targets of this type support one injected application credential source.",
	})
}
