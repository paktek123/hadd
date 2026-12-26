// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"errors"
)

// kubeTrust is the trust material stored on a kubernetes target. It replaces
// whatever a brokered credential or a flag says about the API server.
type kubeTrust struct {
	caCertificate string
	serverName    string
}

// kubeTargetTrust returns the trust material for a session of the given target
// type. A kubernetes target session without both values is refused. Other
// target types have none and keep their behaviour.
func kubeTargetTrust(targetType, caCertificate, serverName string) (*kubeTrust, error) {
	if targetType != "kubernetes" {
		return nil, nil
	}
	if caCertificate == "" || serverName == "" {
		return nil, errors.New("the kubernetes target session carries no CA certificate or TLS server name; refusing to connect without them")
	}
	return &kubeTrust{caCertificate: caCertificate, serverName: serverName}, nil
}
