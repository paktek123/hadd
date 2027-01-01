// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/paktek123/hadd/internal/credential"
	credstatic "github.com/paktek123/hadd/internal/credential/static"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targetkube "github.com/paktek123/hadd/internal/target/kubernetes"
	"google.golang.org/protobuf/proto"
)

// The keys of a client certificate credential, as in a kubeconfig.
const (
	kubeClientCertificateKey = "client-certificate-data"
	kubeClientKeyKey         = "client-key-data"
)

// A kubernetes target brokers credentials or injects one, never both: a
// brokered cluster credential would let the user go around the worker.
const kubernetesPurposesMessage = "A kubernetes target either brokers credentials or injects one, not both."

func refuseKubernetesPurposes() error {
	return handlers.InvalidArgumentErrorf("Errors in provided fields.", map[string]string{
		"injected_application_credential_source_ids": kubernetesPurposesMessage,
	})
}

func isKubernetes(t target.Target) bool { return t.GetType() == targetkube.Subtype }

// checkKubernetesPurposes checks the sources a kubernetes target would have.
func checkKubernetesPurposes(targetId string, brokered, injected []string) error {
	if target.SubtypeFromId(targetId) != targetkube.Subtype || len(brokered) == 0 || len(injected) == 0 {
		return nil
	}
	return refuseKubernetesPurposes()
}

// checkKubernetesPurposesForAdd checks the sources added together with the
// stored ones. The version of the request keeps a concurrent change out.
func checkKubernetesPurposesForAdd(ctx context.Context, repo *target.Repository, targetId string, add target.CredentialSources) error {
	if target.SubtypeFromId(targetId) != targetkube.Subtype {
		return nil
	}
	t, err := repo.LookupTarget(ctx, targetId)
	if err != nil {
		return err
	}
	if t == nil {
		return handlers.NotFoundErrorf("Target %q not found.", targetId)
	}
	brokered, injected := add.BrokeredCredentialIds, add.InjectedApplicationCredentialIds
	for _, s := range t.GetCredentialSources() {
		if s.CredentialPurpose() == credential.BrokeredPurpose {
			brokered = append(brokered, s.Id())
		} else {
			injected = append(injected, s.Id())
		}
	}
	return checkKubernetesPurposes(targetId, brokered, injected)
}

// requireOneKubernetesPurpose refuses a session of a kubernetes target that
// both brokers and injects, or injects more than one credential.
func requireOneKubernetesPurpose(t target.Target, sources []target.CredentialSource) error {
	if !isKubernetes(t) {
		return nil
	}
	var brokered, injected int
	for _, s := range sources {
		if s.CredentialPurpose() == credential.BrokeredPurpose {
			brokered++
		} else {
			injected++
		}
	}
	if injected > 1 || (injected > 0 && brokered > 0) {
		return errors.New(kubernetesPurposesMessage)
	}
	return nil
}

// kubernetesWorkerTerminates reports whether the worker ends the client's TLS
// for a session of t: when the target injects a credential.
func kubernetesWorkerTerminates(t target.Target, sources []target.CredentialSource) bool {
	if !isKubernetes(t) {
		return false
	}
	for _, s := range sources {
		if s.CredentialPurpose() == credential.InjectedApplicationPurpose {
			return true
		}
	}
	return false
}

// kubernetesStaticWorkerCredential returns the worker credential of a json
// credential that holds a client certificate. handled is false for any other
// credential, which staticToWorkerCredential converts. The errors never repeat
// the object.
func kubernetesStaticWorkerCredential(cred credential.Static) (out session.Credential, handled bool, err error) {
	c, ok := cred.(*credstatic.JsonCredential)
	if !ok {
		return nil, false, nil
	}
	object := map[string]any{}
	if json.Unmarshal(c.GetObject(), &object) != nil {
		return nil, false, nil
	}
	return kubernetesClientCertificate(object)
}

// kubernetesDynamicWorkerCredential is kubernetesStaticWorkerCredential for a
// credential of a Vault library without a bearer token credential type.
func kubernetesDynamicWorkerCredential(cred credential.Dynamic) (out session.Credential, handled bool, err error) {
	if _, ok := cred.(credential.BearerToken); ok {
		return nil, false, nil
	}
	secret, ok := cred.Secret().(map[string]any)
	if !ok {
		return nil, false, nil
	}
	return kubernetesClientCertificate(secret)
}

// kubernetesClientCertificate builds the worker credential of a secret with
// base64 encoded PEM client-certificate-data and client-key-data. handled is
// false when the secret has neither. A secret that also has a token, misses one
// of the two, or does not hold a matching pair is refused. The error texts are
// fixed: parse errors are dropped so that no key material can reach them.
func kubernetesClientCertificate(secret map[string]any) (session.Credential, bool, error) {
	certValue, hasCert := secret[kubeClientCertificateKey]
	keyValue, hasKey := secret[kubeClientKeyKey]
	if !hasCert && !hasKey {
		return nil, false, nil
	}
	refuse := func(msg string) (session.Credential, bool, error) {
		return nil, true, errors.New(msg)
	}
	if _, ok := secret["token"]; ok {
		return refuse("the credential holds both a token and a client certificate")
	}
	certText, _ := certValue.(string)
	keyText, _ := keyValue.(string)
	if certText == "" || keyText == "" {
		return refuse("the credential needs both client-certificate-data and client-key-data")
	}
	certPEM, certErr := base64.StdEncoding.DecodeString(certText)
	keyPEM, keyErr := base64.StdEncoding.DecodeString(keyText)
	if certErr != nil || keyErr != nil {
		return refuse("client-certificate-data and client-key-data must be base64 encoded PEM")
	}
	if strings.Contains(string(certPEM), "PRIVATE KEY") {
		return refuse("client-certificate-data must not hold a private key")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return refuse("the client certificate and key do not parse or do not match")
	}
	data, err := proto.Marshal(&serverpb.Credential{
		Credential: &serverpb.Credential_ClientCertificate{
			ClientCertificate: &serverpb.ClientCertificate{
				Certificate: string(certPEM),
				PrivateKey:  string(keyPEM),
			},
		},
	})
	if err != nil {
		return refuse("the client certificate could not be encoded")
	}
	return data, true, nil
}
