// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestTlsTrustAttributeVetting(t *testing.T) {
	bad := &attribute{&pb.KubernetesTargetAttributes{
		CaCertificate: wrapperspb.String("-----BEGIN PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----\n"),
		TlsServerName: wrapperspb.String("not a name CANARY"),
	}}
	want := map[string]string{caCertificateField: invalidCACertificate, tlsServerNameField: invalidTLSServerName}
	assert.Equal(t, want, bad.Vet())
	assert.Equal(t, want, bad.VetForUpdate([]string{caCertificateField, tlsServerNameField}))
	assert.Empty(t, bad.VetForUpdate([]string{}), "values outside the mask are not written")
	for _, msg := range want {
		assert.NotContains(t, msg, "CANARY")
	}

	ok := &attribute{&pb.KubernetesTargetAttributes{TlsServerName: wrapperspb.String("k8s.example.com")}}
	assert.Empty(t, ok.Vet())
	// naming a field with no value clears it
	empty := &attribute{&pb.KubernetesTargetAttributes{}}
	assert.Empty(t, empty.VetForUpdate([]string{caCertificateField, tlsServerNameField}))
}
