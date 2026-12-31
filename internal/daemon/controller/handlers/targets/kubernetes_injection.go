// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/target"
	targetkube "github.com/paktek123/hadd/internal/target/kubernetes"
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
