// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aliases

import (
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/alias/target"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
)

// invalidValueArgument returns the request error for a refused alias value, and
// nil for any other error.
func invalidValueArgument(err error) error {
	var refused *errors.Err
	if !errors.Is(err, target.ErrInvalidValue) || !errors.As(err, &refused) {
		return nil
	}
	return handlers.InvalidArgumentErrorf("Error in provided request.", map[string]string{globals.ValueField: refused.Msg})
}
