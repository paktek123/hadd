// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"strings"

	"github.com/paktek123/hadd/internal/errors"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	roleExternalIdAttribute = "role_external_id"
	// reservedExternalIdPrefix starts the external ids that the awsrds plugin
	// derives from a project id. Plugins share the controller and worker
	// credentials, so a typed one would borrow another project's id.
	reservedExternalIdPrefix = "hadd:"
)

// checkReservedExternalId refuses attributes holding an external id that only
// hadd may derive.
func checkReservedExternalId(ctx context.Context, attributes []byte) error {
	const op = "plugin.checkReservedExternalId"
	attrs := &structpb.Struct{}
	if err := proto.Unmarshal(attributes, attrs); err != nil {
		return errors.Wrap(ctx, err, op, errors.WithCode(errors.InvalidParameter), errors.WithMsg("unable to read attributes"))
	}
	if strings.HasPrefix(attrs.GetFields()[roleExternalIdAttribute].GetStringValue(), reservedExternalIdPrefix) {
		return errors.New(ctx, errors.InvalidParameter, op, `role_external_id must not start with "hadd:"`)
	}
	return nil
}
