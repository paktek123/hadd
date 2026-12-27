// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package password

import (
	"context"

	"github.com/paktek123/hadd/internal/auth/mfa/mfastore"
)

// MFA returns the store of second factors of this repository's accounts.
func (r *Repository) MFA(ctx context.Context) (*mfastore.Repository, error) {
	return mfastore.NewRepository(ctx, r.reader, r.writer, r.kms)
}
