// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import "encoding/json"

const redactedSecret = "[redacted storage bucket secret]"

// BucketSecret holds the decrypted secret of a storage bucket. It is a
// secret-classified value: every formatting path (String, GoString, %v, %+v,
// %#v and JSON) prints a fixed marker, so the secret cannot reach a log line,
// an error, an event or an audit payload by accident. The only way to read the
// bytes is Bytes.
type BucketSecret struct {
	b []byte
}

// NewBucketSecret wraps the given bytes. The slice is copied.
func NewBucketSecret(b []byte) BucketSecret {
	return BucketSecret{b: append([]byte(nil), b...)}
}

// Bytes returns a copy of the secret. An empty secret returns nil.
func (s BucketSecret) Bytes() []byte {
	if len(s.b) == 0 {
		return nil
	}
	return append([]byte(nil), s.b...)
}

// IsEmpty reports whether no secret is held.
func (s BucketSecret) IsEmpty() bool { return len(s.b) == 0 }

// String redacts the secret.
func (s BucketSecret) String() string { return redactedSecret }

// GoString redacts the secret for %#v.
func (s BucketSecret) GoString() string { return redactedSecret }

// MarshalJSON emits only the redaction marker.
func (s BucketSecret) MarshalJSON() ([]byte, error) { return json.Marshal(redactedSecret) }

// MarshalText emits only the redaction marker.
func (s BucketSecret) MarshalText() ([]byte, error) { return []byte(redactedSecret), nil }

// Release overwrites the held bytes in place.
func (s BucketSecret) Release() {
	for i := range s.b {
		s.b[i] = 0
	}
}
