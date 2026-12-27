// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/target"
)

// tlsTrustTarget is a target that stores the trust material its clients verify
// the upstream server against.
type tlsTrustTarget interface {
	TLSTrust(context.Context) (caCertificate, serverName string, err error)
}

// setSessionTLSTrust copies the stored trust material of t, if its type has
// any, into the session authorization data. It comes only from the stored
// target. An unreadable or invalid value is an error.
func setSessionTLSTrust(ctx context.Context, t target.Target, sad *pb.SessionAuthorizationData) error {
	tt, ok := t.(tlsTrustTarget)
	if !ok {
		return nil
	}
	ca, name, err := tt.TLSTrust(ctx)
	if err != nil {
		return err
	}
	sad.CaCertificate, sad.TlsServerName = ca, name
	return nil
}
