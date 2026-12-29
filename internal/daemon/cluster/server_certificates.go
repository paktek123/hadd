// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/rotation"
	"github.com/hashicorp/nodeenrollment/storage/inmem"
	nodetls "github.com/hashicorp/nodeenrollment/tls"
	"github.com/hashicorp/nodeenrollment/types"
	"google.golang.org/protobuf/proto"
)

// GenerateServerCertificates issues the server certificates of a worker
// connection. The controller uses it for its own listener and for workers that
// ask on behalf of their downstream workers.
//
// The cluster's root certificates sign a certificate only for a request that
// the signature of a registered worker proves:
//
//   - A request that skips verification is only used to answer a worker that
//     is enrolling, which does not verify the certificate. Its certificates are
//     signed by roots that are created for the request and then dropped.
//   - A request that names a node id is refused: the library accepts such a
//     request even when its signature does not verify, and no worker sends one.
func GenerateServerCertificates(
	ctx context.Context,
	storage nodeenrollment.Storage,
	req *types.GenerateServerCertificatesRequest,
	opt ...nodeenrollment.Option,
) (*types.GenerateServerCertificatesResponse, error) {
	const op = "cluster.GenerateServerCertificates"
	switch {
	case req == nil:
		return nil, fmt.Errorf("%s: nil request", op)
	case req.SkipVerification:
		return unverifiedServerCertificates(ctx, req)
	case req.NodeId != "":
		return nil, fmt.Errorf("%s: %w", op, errors.New("a request can not name a node id"))
	}
	// The common name is only set to answer an enrolling worker.
	verified := proto.Clone(req).(*types.GenerateServerCertificatesRequest)
	verified.CommonName = ""
	return nodetls.GenerateServerCertificates(ctx, storage, verified, opt...)
}

// unverifiedServerCertificates issues certificates that nothing trusts.
func unverifiedServerCertificates(ctx context.Context, req *types.GenerateServerCertificatesRequest) (*types.GenerateServerCertificatesResponse, error) {
	const op = "cluster.unverifiedServerCertificates"
	roots, err := inmem.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if _, err := rotation.RotateRootCertificates(ctx, roots); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	// The client state is not passed on, since nothing has proven it.
	return nodetls.GenerateServerCertificates(ctx, roots, &types.GenerateServerCertificatesRequest{
		SkipVerification:         true,
		CertificatePublicKeyPkix: req.CertificatePublicKeyPkix,
		Nonce:                    req.Nonce,
		CommonName:               req.CommonName,
	})
}
