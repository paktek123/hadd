// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	apiproxy "github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/targets"
)

// kubeCredentialKeys are the fields that mark a secret as one of the shapes
// kubecreds.Parse reads.
var kubeCredentialKeys = []string{
	"token", "service_account_token",
	"client-certificate-data", "client-key-data",
	"kubeconfig", "clusters",
}

// kubeCredentialMap returns the decoded credential map of a session
// credential, or nil if it is not a candidate for a kubeconfig. A json
// credential is always one. With vaultGeneric set, so is the untyped reply of a
// Vault generic library that carries one of kubeCredentialKeys: such a library
// cannot be given the json type.
func kubeCredentialMap(c *targets.SessionCredential, vaultGeneric bool) map[string]any {
	if c == nil || c.CredentialSource == nil {
		return nil
	}
	typ := c.CredentialSource.CredentialType
	untyped := vaultGeneric && typ == "" && c.CredentialSource.Type == "vault-generic"
	if typ != "json" && !untyped {
		return nil
	}
	m := c.Credential
	if c.Secret != nil && c.Secret.Decoded != nil {
		m = c.Secret.Decoded
	}
	// A Vault KV version 2 secret arrives as exactly "data" and "metadata". Unwrap
	// here so that kubecreds.Parse never sees the wrapper.
	if data, ok := m["data"].(map[string]any); ok && len(m) == 2 {
		if _, ok := m["metadata"].(map[string]any); ok {
			m = data
		}
	}
	if untyped && !slices.ContainsFunc(kubeCredentialKeys, func(k string) bool { _, ok := m[k]; return ok }) {
		return nil
	}
	return m
}

// kubeExecInputs is the result of preparing a kubernetes connect session.
type kubeExecInputs struct {
	// Env holds environment entries (KUBECONFIG) for the client process.
	Env []string
	// Cleanup removes the generated kubeconfig; it is never nil.
	Cleanup func() error
	// Used is the credential that was consumed, or nil if none was brokered.
	Used *targets.SessionCredential
}

// prepareKubeconfig builds a private kubeconfig from the brokered kubernetes
// credential of the session, if there is one. Without one it returns (nil, nil)
// and the caller keeps the flag-only behaviour. A Vault generic library reply is
// read only for a kubernetes target (f.trust set); other targets keep printing
// it. It fails closed: more than one kubernetes credential, a non-https scheme, a missing server
// name, an unsupported credential shape or an exec-plugin kubeconfig all
// return an error and leave no file behind. Errors never contain credential
// material.
func (f *kubeFlags) prepareKubeconfig(endpoint, localAddr string, sessionCreds []*targets.SessionCredential) (*kubeExecInputs, error) {
	var picked *targets.SessionCredential
	var pickedMap map[string]any
	for _, sc := range sessionCreds {
		m := kubeCredentialMap(sc, f.trust != nil)
		if m == nil {
			continue
		}
		if picked != nil {
			return nil, errors.New("more than one kubernetes credential was brokered; kubernetes targets accept exactly one")
		}
		picked, pickedMap = sc, m
	}
	if picked == nil {
		return nil, nil
	}
	if f.flagKubeScheme != "https" {
		return nil, errors.New("brokered kubernetes credentials require the https scheme")
	}

	// A target's stored name wins and cannot be overridden. Otherwise -host
	// wins, then the name in a brokered kubeconfig, then the endpoint host.
	if f.trust != nil && f.flagKubeHost != "" {
		return nil, errors.New("-host cannot override the TLS server name stored on a kubernetes target")
	}
	var endpointHost string
	if f.trust == nil && f.flagKubeHost == "" && endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, errors.New("error parsing endpoint URL")
		}
		endpointHost = u.Hostname()
	}
	host := strings.TrimSuffix(f.flagKubeHost, "/")

	var targetCA []byte
	if f.trust != nil {
		host = strings.TrimSuffix(f.trust.serverName, "/")
		targetCA = []byte(f.trust.caCertificate)
	}
	path, cleanup, err := kubeconfigFromCredential(pickedMap, localAddr, host, f.flagKubeNamespace, targetCA, endpointHost)
	if err != nil {
		return nil, err
	}
	return &kubeExecInputs{
		Env:     []string{"KUBECONFIG=" + path},
		Cleanup: cleanup,
		Used:    picked,
	}, nil
}

// requireKubeconfigForKubernetesTarget refuses a session for a target of type
// "kubernetes" that carries no usable brokered credential. Such a session must
// connect through the generated kubeconfig (server, TLS server name and
// credential); falling back to bare --server flags would connect without the
// brokered credential and without the TLS server name. Other target types are
// unchanged. The error never contains credential material.
func requireKubeconfigForKubernetesTarget(targetType string, in *kubeExecInputs) error {
	if targetType != "kubernetes" || in != nil {
		return nil
	}
	return errors.New("the kubernetes target session carries no usable brokered kubernetes credential; refusing to connect without it")
}

// dropUsedCredential removes the credential that went into the kubeconfig, so
// that it is not printed. A secret with extra keys, such as a token next to a
// password, is parsed as a password or key credential rather than as an
// unspecified one, so every class is checked.
func dropUsedCredential(creds apiproxy.Credentials, used *targets.SessionCredential) apiproxy.Credentials {
	if used == nil {
		return creds
	}
	kept := creds.Unspecified[:0:0]
	for _, u := range creds.Unspecified {
		if u != used {
			kept = append(kept, u)
		}
	}
	creds.Unspecified = kept
	for i := range creds.UsernamePassword {
		if creds.UsernamePassword[i].Raw == used {
			creds.UsernamePassword[i].Consumed = true
		}
	}
	for i := range creds.Password {
		if creds.Password[i].Raw == used {
			creds.Password[i].Consumed = true
		}
	}
	for i := range creds.SshPrivateKey {
		if creds.SshPrivateKey[i].Raw == used {
			creds.SshPrivateKey[i].Consumed = true
		}
	}
	return creds
}
