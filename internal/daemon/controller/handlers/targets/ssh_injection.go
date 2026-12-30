// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"slices"
	"strings"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/target"
)

const (
	sshPolicyKeysMask = "hostkeypolicykeys"
	sshPolicyCasMask  = "hostkeypolicycas"
)

// injectedSourceIds returns the ids of the sources that are not brokered. A
// purpose this code does not know counts as injected.
func injectedSourceIds(sources []target.CredentialSource) []string {
	var ids []string
	for _, s := range sources {
		if s.CredentialPurpose() != credential.BrokeredPurpose && !slices.Contains(ids, s.Id()) {
			ids = append(ids, s.Id())
		}
	}
	return ids
}

// checkSshInjectedSources refuses to leave an ssh target with more than one
// injected credential source, or with one and no valid host key policy. ids
// are the injected sources the target would have afterwards. Other target types
// are not affected.
func checkSshInjectedSources(ctx context.Context, t target.Target, ids []string) error {
	if t.GetType() != sshSubtype || len(ids) == 0 {
		return nil
	}
	badFields := map[string]string{}
	if len(ids) > 1 {
		badFields["injected_application_credential_source_ids"] = "SSH targets support one injected application credential source."
	} else if r, ok := t.(hostKeyPolicyReader); !ok {
		badFields["injected_application_credential_source_ids"] = "The target needs a host key policy first."
	} else if keys, cas, err := r.HostKeyPolicy(ctx); err != nil || len(keys)+len(cas) == 0 {
		badFields["injected_application_credential_source_ids"] = "The target needs a host key policy first."
	}
	if len(badFields) > 0 {
		return handlers.InvalidArgumentErrorf("Errors in provided fields.", badFields)
	}
	return nil
}

// checkRecordingKeepsSource refuses to leave a recorded ssh or rdp target
// without an injected credential source. ids are the injected sources the
// target would have afterwards.
func checkRecordingKeepsSource(t target.Target, ids []string) error {
	if (t.GetType() != sshSubtype && t.GetType() != rdpSubtype) || !t.GetEnableSessionRecording() || len(ids) > 0 {
		return nil
	}
	return handlers.InvalidArgumentErrorf("Errors in provided fields.", map[string]string{
		"injected_application_credential_source_ids": "Disable session recording before removing the injected credential source.",
	})
}

// sshPolicyStore is an ssh target whose host key policy can be replaced.
type sshPolicyStore interface {
	hostKeyPolicyReader
	SetHostKeyPolicy(ctx context.Context, keys, cas []string) error
}

// checkSshPolicyUpdate checks the policy an update would leave on an ssh
// target: the masked lists of update together with the stored others. It has to
// stay valid as a whole, and non-empty while a credential is injected or the
// session is recorded.
func checkSshPolicyUpdate(ctx context.Context, current target.Target, sources []target.CredentialSource, update target.Target, mask []string) error {
	setKeys, setCas := slices.ContainsFunc(mask, foldEqual(sshPolicyKeysMask)), slices.ContainsFunc(mask, foldEqual(sshPolicyCasMask))
	if current.GetType() != sshSubtype || !policyMasked(mask) {
		return nil
	}
	refuse := func(msg string) error {
		return handlers.InvalidArgumentErrorf("Errors in provided fields.", map[string]string{"attributes.host_key_policy_keys": msg})
	}
	stored, ok := current.(sshPolicyStore)
	next, ok2 := update.(sshPolicyStore)
	if !ok || !ok2 {
		return refuse("The host key policy cannot be checked.")
	}
	var keys, cas []string
	if !setKeys || !setCas {
		var err error
		if keys, cas, err = stored.HostKeyPolicy(ctx); err != nil {
			return refuse("The stored host key policy is invalid. Replace both lists.")
		}
	}
	newKeys, newCas, err := next.HostKeyPolicy(ctx)
	if err != nil {
		return refuse("Invalid host key policy.")
	}
	if setKeys {
		keys = newKeys
	}
	if setCas {
		cas = newCas
	}
	if err := stored.SetHostKeyPolicy(ctx, keys, cas); err != nil {
		return refuse("Invalid host key policy.")
	}
	if len(keys)+len(cas) == 0 && sshFeaturesEnabled(current, sources) {
		return refuse("A host key policy is required while a credential is injected.")
	}
	return nil
}

// policyMasked reports whether an update mask names a host key policy list.
func policyMasked(mask []string) bool {
	return slices.ContainsFunc(mask, foldEqual(sshPolicyKeysMask)) || slices.ContainsFunc(mask, foldEqual(sshPolicyCasMask))
}

func foldEqual(want string) func(string) bool {
	return func(s string) bool { return strings.EqualFold(s, want) }
}
