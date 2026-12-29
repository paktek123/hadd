// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
)

var recordingCredentialKinds = map[session.RecordingCredentialKind]pbs.RecordingCredential_Kind{
	session.RecordingCredentialUsernamePassword:    pbs.RecordingCredential_KIND_STATIC_USERNAME_PASSWORD,
	session.RecordingCredentialSshPrivateKey:       pbs.RecordingCredential_KIND_STATIC_SSH_PRIVATE_KEY,
	session.RecordingCredentialJson:                pbs.RecordingCredential_KIND_STATIC_JSON,
	session.RecordingCredentialVaultLibrary:        pbs.RecordingCredential_KIND_VAULT_LIBRARY,
	session.RecordingCredentialVaultSshCertificate: pbs.RecordingCredential_KIND_VAULT_SSH_CERTIFICATE_LIBRARY,
}

func recordingCredentials(creds []session.RecordingCredential) []*pbs.RecordingCredential {
	var out []*pbs.RecordingCredential
	for _, c := range creds {
		out = append(out, &pbs.RecordingCredential{
			Kind:              recordingCredentialKinds[c.Kind],
			PublicId:          c.PublicId,
			Username:          c.Username,
			CredentialStoreId: c.StoreId,
			ProjectId:         c.ProjectId,
		})
	}
	return out
}
