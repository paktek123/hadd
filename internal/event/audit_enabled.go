// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

// AuditEnabled reports whether e emits audit events. WriteAudit succeeds without
// writing anything when it does not, so a caller that must not act without a
// record has to ask first.
func (e *Eventer) AuditEnabled() bool {
	return e != nil && e.conf.AuditEnabled
}
