// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package services

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHttpSessionInputSecretsAreClassified(t *testing.T) {
	for msg, fields := range map[any][]string{
		&HttpSessionInput{}:       {"InjectedCredential"},
		&HttpInjectedCredential{}: {"Username", "Password", "Token"},
	} {
		typ := reflect.TypeOf(msg).Elem()
		for _, name := range fields {
			f, ok := typ.FieldByName(name)
			assert.True(t, ok, name)
			assert.Equal(t, "secret", f.Tag.Get("class"), name)
		}
	}
}
