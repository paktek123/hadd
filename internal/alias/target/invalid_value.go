// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package target

import (
	"context"
	stderrors "errors"
	"fmt"
	"strings"

	"github.com/paktek123/hadd/internal/errors"
)

// ErrInvalidValue is wrapped by the error returned when the database refuses an
// alias value, so that callers can tell it apart from their own failures.
var ErrInvalidValue = stderrors.New("invalid alias value")

// valueConstraints are the database constraints on an alias value and what each
// one says about a value that breaks it.
var valueConstraints = []struct{ name, problem string }{
	{"wt_target_alias_value_shape", "contains invalid characters"},
	{"wt_target_alias_tld_not_only_numeric", "cannot end in a label made only of numbers"},
	{"wt_target_alias_too_long", "is too long"},
	{"wt_alias_too_short", "is too short"},
	// The constraint name is spelled this way in the schema
	{"wt_alias_no_suround_spaces", "cannot start or end with a space"}, //nolint:misspell
}

// invalidValueError returns the error to report when err shows that value broke
// a constraint on alias values, and nil otherwise.
func invalidValueError(ctx context.Context, op errors.Op, err error, value string) error {
	for _, c := range valueConstraints {
		if strings.Contains(err.Error(), c.name) {
			return errors.New(ctx, errors.InvalidParameter, op,
				fmt.Sprintf("alias value %q %s", value, c.problem), errors.WithWrap(ErrInvalidValue))
		}
	}
	return nil
}
