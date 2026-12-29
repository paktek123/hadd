// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"crypto/x509"

	"github.com/hashicorp/nodeenrollment"
)

// ClientCertificatesOnly is the option of a worker listener that accepts a
// connection only with a certificate issued for client use. The library's own
// setting also accepts certificates issued for server use.
func ClientCertificatesOnly() nodeenrollment.Option {
	return nodeenrollment.WithTlsVerifyOptionsFunc(func(roots *x509.CertPool) x509.VerifyOptions {
		return x509.VerifyOptions{
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
	})
}
