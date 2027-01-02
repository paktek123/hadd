// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package webauthnverify

import (
	"encoding/base64"
	"encoding/json"
)

// timeoutMillis is the time the browser is asked to wait: the life of a
// challenge.
const timeoutMillis = 5 * 60 * 1000

type descriptor struct {
	Type string `json:"type"`
	Id   string `json:"id"`
}

func descriptors(ids [][]byte) []descriptor {
	out := make([]descriptor, 0, len(ids))
	for _, id := range ids {
		out = append(out, descriptor{Type: "public-key", Id: base64.RawURLEncoding.EncodeToString(id)})
	}
	return out
}

// CreationOptions returns the JSON of the publicKey options of
// navigator.credentials.create, with binary values in unpadded base64url.
// userHandle identifies the account to the authenticator and must not hold
// personal data; name is what the authenticator shows. existing are the
// credential ids the account already has, so that a key is not added twice.
// User verification is required and no attestation is asked for.
func (rp *RelyingParty) CreationOptions(challenge, userHandle []byte, name string, existing [][]byte) ([]byte, error) {
	if rp == nil || len(challenge) != ChallengeSize || len(userHandle) == 0 || len(userHandle) > 64 || name == "" {
		return nil, ErrSettings
	}
	params := make([]map[string]any, 0, len(algorithms))
	for _, a := range algorithms {
		params = append(params, map[string]any{"type": "public-key", "alg": int(a.Algorithm)})
	}
	return json.Marshal(map[string]any{
		"rp": map[string]string{"id": rp.id, "name": "hadd"},
		"user": map[string]string{
			"id": base64.RawURLEncoding.EncodeToString(userHandle), "name": name, "displayName": name,
		},
		"challenge":          base64.RawURLEncoding.EncodeToString(challenge),
		"pubKeyCredParams":   params,
		"excludeCredentials": descriptors(existing),
		"authenticatorSelection": map[string]string{
			"userVerification": "required",
		},
		"attestation": "none",
		"timeout":     timeoutMillis,
	})
}

// RequestOptions returns the JSON of the publicKey options of
// navigator.credentials.get for an account with the given credential ids.
func (rp *RelyingParty) RequestOptions(challenge []byte, allowed [][]byte) ([]byte, error) {
	if rp == nil || len(challenge) != ChallengeSize || len(allowed) == 0 {
		return nil, ErrSettings
	}
	return json.Marshal(map[string]any{
		"rpId":             rp.id,
		"challenge":        base64.RawURLEncoding.EncodeToString(challenge),
		"allowCredentials": descriptors(allowed),
		"userVerification": "required",
		"timeout":          timeoutMillis,
	})
}
