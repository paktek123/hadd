// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import "regexp"

var usSSNRe = regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`)

// USSSNDetector finds US Social Security numbers written with dashes
// (AAA-GG-SSSS). Numbers that are never issued (area 000, 666 or 900 to 999,
// group 00, serial 0000) are left alone. Digits without dashes are not matched,
// because any nine digit number would be.
//
// It is not one of the built-in rules: a rule has to select it.
func USSSNDetector() Detector {
	return &RegexDetector{name: string(KindUSSSN), re: usSSNRe, validate: validUSSSN}
}

func validUSSSN(m []byte) bool {
	area, group, serial := string(m[0:3]), string(m[4:6]), string(m[7:11])
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}
