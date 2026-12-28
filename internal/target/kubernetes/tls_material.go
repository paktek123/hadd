// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"

	"github.com/paktek123/hadd/internal/target/tlstrust"
)

// maxCACertificateBytes caps the stored CA bundle.
const maxCACertificateBytes = tlstrust.MaxCACertificateBytes

func validateCACertificate(ctx context.Context, ca string) error {
	return tlstrust.ValidateCACertificate(ctx, ca)
}

func validateTLSServerName(ctx context.Context, name string) error {
	return tlstrust.ValidateTLSServerName(ctx, name)
}
