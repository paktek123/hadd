// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"fmt"
	"strconv"
	"time"

	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/auth/mfa/stepup"
	"github.com/paktek123/hadd/internal/cmd/base"
)

const mfaMaxAgeFlag = "mfa-max-age-seconds"

// mfaMaxAgeVar adds the flag that makes a target need a recent second factor.
func mfaMaxAgeVar(fs *base.FlagSet, value *string) {
	fs.StringVar(&base.StringVar{
		Name:   mfaMaxAgeFlag,
		Target: value,
		Usage:  `Authorizing a session needs a sign-in with a second factor no older than this, at most 12h. Can be specified as an integer number of seconds or a duration string. "null" removes the requirement.`,
	})
}

// addMfaMaxAge adds the option the flag's value asks for.
func addMfaMaxAge(value string, opts *[]targets.Option) error {
	switch value {
	case "":
		return nil
	case "null":
		*opts = append(*opts, targets.DefaultMfaMaxAgeSeconds())
		return nil
	}
	age, err := time.ParseDuration(value)
	if seconds, serr := strconv.ParseUint(value, 10, 32); serr == nil {
		age, err = time.Duration(seconds)*time.Second, nil
	}
	if err != nil || age < time.Second || age > stepup.MaxAge {
		return fmt.Errorf("Error parsing %q: %s must be between 1 second and %s", value, mfaMaxAgeFlag, stepup.MaxAge)
	}
	*opts = append(*opts, targets.WithMfaMaxAgeSeconds(uint32(age.Seconds())))
	return nil
}
