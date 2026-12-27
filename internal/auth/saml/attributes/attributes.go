// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package attributes maps the attributes of a verified SAML assertion to the
// account fields hadd stores. No SAML auth method exists yet.
package attributes

import (
	"errors"
	"slices"
	"strings"
	"unicode"
)

const (
	maxValue  = 512
	maxGroups = 1000
)

// ErrInvalid is returned when an assertion's attributes cannot be used.
var ErrInvalid = errors.New("saml: invalid assertion attributes")

// Mapping names the assertion attribute holding each field. An empty name
// means the field is not mapped.
type Mapping struct {
	Email    string
	FullName string
	Groups   string
}

// Account is the mapped result.
type Account struct {
	Subject  string
	Email    string
	FullName string
	Groups   []string // sorted, without duplicates
}

// persistent is the only NameID format that keeps naming the same person.
const persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

// Subject returns the NameID to key the account by. Any other format than
// persistent is refused, including transient and an unstated one.
func Subject(format, nameId string) (string, error) {
	if format != persistent || strings.TrimSpace(nameId) == "" || !valid(nameId) {
		return "", ErrInvalid
	}
	return nameId, nil
}

// Map builds the account from the NameID subject and the attributes. A mapped
// attribute that is absent leaves the field empty; an email or name with more
// than one value is refused rather than picking one.
func Map(m Mapping, subject string, attrs map[string][]string) (Account, error) {
	if subject == "" || !valid(subject) {
		return Account{}, ErrInvalid
	}
	a := Account{Subject: subject}
	for _, f := range []struct {
		name string
		dst  *string
	}{{m.Email, &a.Email}, {m.FullName, &a.FullName}} {
		if f.name == "" {
			continue
		}
		v := attrs[f.name]
		if len(v) > 1 || (len(v) == 1 && !valid(v[0])) {
			return Account{}, ErrInvalid
		}
		if len(v) == 1 {
			*f.dst = strings.TrimSpace(v[0])
		}
	}
	if m.Groups != "" {
		v := attrs[m.Groups]
		if len(v) > maxGroups {
			return Account{}, ErrInvalid
		}
		for _, g := range v {
			if g == "" || !valid(g) {
				return Account{}, ErrInvalid
			}
		}
		a.Groups = slices.Clone(v)
		slices.Sort(a.Groups)
		a.Groups = slices.Compact(a.Groups)
	}
	return a, nil
}

func valid(s string) bool {
	return len(s) <= maxValue && !strings.ContainsFunc(s, unicode.IsControl)
}
