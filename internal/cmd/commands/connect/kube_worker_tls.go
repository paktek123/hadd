// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/paktek123/hadd/api/targets"
)

// prepareWorkerKubeconfig builds the kubeconfig of a session whose worker ends
// the client's TLS and injects the cluster credential. kubectl trusts the
// session certificate and nothing else, expects the session id as the server
// name, and presents the same certificate, without which the worker refuses it.
// The kubeconfig holds no cluster credential.
func (f *kubeFlags) prepareWorkerKubeconfig(sessionId, localAddr string, certificate, privateKey []byte, brokered []*targets.SessionCredential) (*kubeExecInputs, error) {
	switch {
	case sessionId == "" || len(certificate) == 0 || len(privateKey) != ed25519.PrivateKeySize:
		return nil, errors.New("the session carries no certificate and key to reach the worker with")
	case len(brokered) != 0:
		return nil, errors.New("the session both brokers and injects a credential; refusing to connect")
	case f.flagKubeStyle != "kubectl":
		return nil, errors.New("a target with an injected credential can only be used with the kubectl style")
	case f.flagKubeScheme != "https":
		return nil, errors.New("a target with an injected credential requires the https scheme")
	case f.flagKubeHost != "":
		return nil, errors.New("-host cannot be used with a target with an injected credential")
	}
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(privateKey))
	if err != nil {
		return nil, errors.New("the session key cannot be encoded")
	}
	certPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})
	content, err := buildKubeconfig(kubeconfigInput{
		ProxyAddr:     localAddr,
		TLSServerName: sessionId,
		CACertPEM:     certPem,
		ClientCertPEM: certPem,
		ClientKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		Namespace:     f.flagKubeNamespace,
	})
	if err != nil {
		return nil, err
	}
	file, cleanup, err := writeKubeconfigTemp(content)
	if err != nil {
		return nil, err
	}
	return &kubeExecInputs{Env: []string{"KUBECONFIG=" + file}, Cleanup: cleanup}, nil
}
