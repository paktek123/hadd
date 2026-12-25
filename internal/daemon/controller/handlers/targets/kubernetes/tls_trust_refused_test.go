// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestTlsTrustAttributesAreRefused(t *testing.T) {
	a := &attribute{&pb.KubernetesTargetAttributes{
		CaCertificate: wrapperspb.String("CANARY"),
		TlsServerName: wrapperspb.String("CANARY"),
	}}
	want := map[string]string{caCertificateField: tlsTrustRefused, tlsServerNameField: tlsTrustRefused}
	assert.Equal(t, want, a.Vet())

	empty := &attribute{&pb.KubernetesTargetAttributes{}}
	assert.Empty(t, empty.Vet())
	// naming either field in the update mask is refused, also to clear it
	assert.Equal(t, want, empty.VetForUpdate([]string{caCertificateField, tlsServerNameField}))
	assert.Empty(t, empty.VetForUpdate([]string{}))
}
