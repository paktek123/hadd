// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package postgres

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/target/tlstrust"
)

// TLSTrust returns the CA bundle and TLS server name stored on the target. The
// trust material lives on the target only: there is no other source and no
// option to skip verification. Both values are validated again on every read;
// an invalid stored value is an error, never a partial result. Two empty
// strings with a nil error mean nothing is stored; a consumer that needs trust
// material must refuse that case.
func (t *Target) TLSTrust(ctx context.Context) (caCertificate, serverName string, err error) {
	const op = "postgres.(Target).TLSTrust"
	ca, name := t.GetCaCertificate(), t.GetTlsServerName()
	if err := validateTLSTrust(ctx, ca, name); err != nil {
		return "", "", errors.Wrap(ctx, err, op)
	}
	return ca, name, nil
}

// SetTLSTrust validates and replaces both values together. Empty means unset.
// An invalid value is refused with a fixed error that never contains the
// certificate text.
func (t *Target) SetTLSTrust(ctx context.Context, caCertificate, serverName string) error {
	const op = "postgres.(Target).SetTLSTrust"
	if err := validateTLSTrust(ctx, caCertificate, serverName); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	t.CaCertificate, t.TlsServerName = caCertificate, serverName
	return nil
}

// SetStoredTLSTrust sets the stored form as read from the database. It does
// not validate: TLSTrust does, on every read.
func (t *Target) SetStoredTLSTrust(caCertificate, serverName string) {
	t.CaCertificate, t.TlsServerName = caCertificate, serverName
}

func validateTLSTrust(ctx context.Context, ca, name string) error {
	if ca != "" {
		if err := tlstrust.ValidateCACertificate(ctx, ca); err != nil {
			return err
		}
	}
	if name != "" {
		if err := tlstrust.ValidateTLSServerName(ctx, name); err != nil {
			return err
		}
	}
	return nil
}
