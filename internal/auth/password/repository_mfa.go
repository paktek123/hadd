// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package password

import (
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/kms"
)

// Storage returns what a store of data belonging to this repository's accounts,
// such as their second factors, is built from. It is a method here and not a
// call into that store because the store's tests use this package.
func (r *Repository) Storage() (db.Reader, db.Writer, *kms.Kms) {
	return r.reader, r.writer, r.kms
}
