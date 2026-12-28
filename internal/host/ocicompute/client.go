// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ocicompute

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/core"
)

// domains are the only places a signed request is sent to.
var domains = []string{".oraclecloud.com", ".oraclegovcloud.com", ".oraclegovcloud.uk", ".oraclecloud.eu"}

// guard refuses any request that is not HTTPS to an OCI domain, whatever the
// SDK resolved from its environment or files. Redirects pass through it too.
type guard struct{ next *http.Client }

func (g guard) Do(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || !slices.ContainsFunc(domains, func(d string) bool {
		return strings.HasSuffix(r.URL.Hostname(), d)
	}) {
		return nil, errors.New("refused a request outside OCI")
	}
	return g.next.Do(r)
}

func newGuard() guard {
	return guard{next: &http.Client{
		Timeout: time.Minute,
		// The default client would follow a redirect without asking again.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func validKey(pem, passphrase string) bool {
	_, err := common.PrivateKeyFromBytesWithPassword([]byte(pem), []byte(passphrase))
	return err == nil
}

type client struct {
	core.ComputeClient
	network core.VirtualNetworkClient
}

func (c client) GetVnic(ctx context.Context, r core.GetVnicRequest) (core.GetVnicResponse, error) {
	return c.network.GetVnic(ctx, r)
}

// newClient makes the OCI clients from the catalog's own key only: no config
// file, environment credential or instance principal is used.
func newClient(_ context.Context, s settings) (API, error) {
	provider := common.NewRawConfigurationProvider(s.tenancy, s.user, s.region, s.fingerprint, s.privateKey, &s.passphrase)
	compute, err := core.NewComputeClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, err
	}
	network, err := core.NewVirtualNetworkClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, err
	}
	compute.HTTPClient, network.HTTPClient = newGuard(), newGuard()
	return client{ComputeClient: compute, network: network}, nil
}
