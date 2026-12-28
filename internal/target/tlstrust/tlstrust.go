// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package tlstrust validates the public TLS trust material a target stores: a
// CA bundle and the name a server certificate must carry. The errors never
// contain the values.
package tlstrust

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"

	"github.com/paktek123/hadd/internal/errors"
)

const (
	// MaxCACertificateBytes caps the stored CA bundle (64 KiB).
	MaxCACertificateBytes = 64 * 1024
	// maxTLSServerNameLength is the longest DNS name (RFC 1035).
	maxTLSServerNameLength = 253
	// maxDNSLabelLength is the longest DNS label (RFC 1035).
	maxDNSLabelLength = 63
)

// ValidateCACertificate checks that ca is a non-empty PEM bundle made only of
// X.509 CERTIFICATE blocks that parse. Private keys, other PEM block types and
// trailing non-PEM data are refused, so no secret can be stored as the trust
// anchor. The bundle holds public certificates only.
func ValidateCACertificate(ctx context.Context, ca string) error {
	const op = "tlstrust.ValidateCACertificate"
	if ca == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate is empty")
	}
	if len(ca) > MaxCACertificateBytes {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate exceeds 64 KiB")
	}
	rest := []byte(ca)
	count := 0
	for {
		// pem.Decode skips anything before the next BEGIN line, including a
		// broken block, so require each block to start where the last ended.
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			break
		}
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN")) != 1 || len(block.Headers) != 0 {
			return errors.New(ctx, errors.InvalidParameter, op, "ca certificate contains data outside PEM blocks")
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return errors.New(ctx, errors.InvalidParameter, op, "ca certificate must contain only CERTIFICATE blocks")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return errors.New(ctx, errors.InvalidParameter, op, "ca certificate block does not parse as X.509")
		}
		count++
	}
	if count == 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate contains no PEM certificate")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate contains data outside PEM blocks")
	}
	return nil
}

// ValidateTLSServerName checks that name is a plain DNS name (no scheme, port,
// wildcard, IP literal or whitespace) that a TLS certificate can be verified
// against.
func ValidateTLSServerName(ctx context.Context, name string) error {
	const op = "tlstrust.ValidateTLSServerName"
	fail := func(msg string) error {
		return errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	if name == "" {
		return fail("tls server name is empty")
	}
	if len(name) > maxTLSServerNameLength {
		return fail("tls server name is longer than 253 characters")
	}
	if net.ParseIP(name) != nil {
		return fail("tls server name must not be an IP literal")
	}
	labels := strings.Split(name, ".")
	if allNumeric(labels[len(labels)-1]) {
		// A dotted-quad such as 10.0.0.5 is an IPv4 literal even though every
		// label is a valid DNS label.
		return fail("tls server name must not end in an all-numeric label")
	}
	for _, label := range labels {
		switch {
		case label == "":
			return fail("tls server name has an empty label")
		case len(label) > maxDNSLabelLength:
			return fail("tls server name has a label longer than 63 characters")
		case label[0] == '-' || label[len(label)-1] == '-':
			return fail("tls server name label starts or ends with a hyphen")
		}
		for _, c := range label {
			isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isLetter && !isDigit && c != '-' {
				return fail("tls server name contains a character that is not allowed in a DNS name")
			}
		}
	}
	return nil
}

// allNumeric reports whether s is non-empty and made only of ASCII digits.
func allNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
