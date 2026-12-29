// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"github.com/paktek123/hadd/internal/target/tlstrust"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const redactedPrivateKey = "[redacted: private key]"

// caFieldNames are the request fields that take CA certificates. They are
// recorded in clear, and a combined certificate and key file is an easy mistake.
var caFieldNames = map[string]bool{"ca_certificate": true, "ca_cert": true}

// redactPrivateKeysInCAFields replaces a CA field that holds a private key, in
// place. It is for the copy of a request that is written to events: the handler
// still sees the original and refuses it.
func redactPrivateKeysInCAFields(msg proto.Message) {
	if msg == nil {
		return
	}
	redactMessage(msg.ProtoReflect())
}

func redactMessage(m protoreflect.Message) {
	// Attributes of an unknown subtype stay an untyped struct.
	if s, ok := m.Interface().(*structpb.Struct); ok {
		redactStruct(s)
		return
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				v.Map().Range(func(_ protoreflect.MapKey, e protoreflect.Value) bool {
					redactMessage(e.Message())
					return true
				})
			}
		case fd.IsList():
			if fd.Kind() == protoreflect.MessageKind {
				for i := 0; i < v.List().Len(); i++ {
					redactMessage(v.List().Get(i).Message())
				}
			}
		case fd.Kind() == protoreflect.StringKind:
			if caFieldNames[string(fd.Name())] && tlstrust.ContainsPrivateKey(v.String()) {
				m.Set(fd, protoreflect.ValueOfString(redactedPrivateKey))
			}
		case fd.Kind() == protoreflect.MessageKind:
			if w, ok := v.Message().Interface().(*wrapperspb.StringValue); ok {
				if caFieldNames[string(fd.Name())] && tlstrust.ContainsPrivateKey(w.GetValue()) {
					w.Value = redactedPrivateKey
				}
				return true
			}
			redactMessage(v.Message())
		}
		return true
	})
}

func redactStruct(s *structpb.Struct) {
	for name, v := range s.GetFields() {
		if caFieldNames[name] && tlstrust.ContainsPrivateKey(v.GetStringValue()) {
			s.Fields[name] = structpb.NewStringValue(redactedPrivateKey)
			continue
		}
		if nested := v.GetStructValue(); nested != nil {
			redactStruct(nested)
		}
	}
}
