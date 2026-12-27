// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package response checks the structure of a SAML 2.0 response before its
// signature is verified, to refuse the shapes that signature wrapping attacks
// rely on. It establishes no trust: nothing it reads may be used as a claim.
// The assertion must still be verified, and every claim read from the verified
// element. No SAML auth method exists yet.
package response

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

const (
	// MaxLength bounds a decoded response.
	MaxLength = 256 * 1024
	maxDepth  = 32
	protocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	assertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	success   = "urn:oasis:names:tc:SAML:2.0:status:Success"
)

// ErrRefused is returned for a response that must not be processed further.
var ErrRefused = errors.New("saml: response refused")

// Check accepts a successful response addressed to acsURL that answers a
// request and holds exactly one unencrypted assertion, as a direct child, with
// no repeated ID and no DTD. It returns the InResponseTo value, unverified,
// for finding the outstanding request.
func Check(doc []byte, acsURL string) (string, error) {
	if len(doc) > MaxLength || acsURL == "" {
		return "", ErrRefused
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	ids := map[string]bool{}
	var inResponseTo string
	var stack []xml.Name
	var roots, assertions, statuses int
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", ErrRefused
		}
		switch e := t.(type) {
		case xml.Directive:
			return "", ErrRefused
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.StartElement:
			if len(stack) >= maxDepth {
				return "", ErrRefused
			}
			attrs := map[string]string{}
			for _, a := range e.Attr {
				// Verification libraries resolve references by ID in any
				// case and with or without a prefix, so all count.
				if strings.EqualFold(a.Name.Local, "id") {
					if a.Value == "" || ids[a.Value] {
						return "", ErrRefused
					}
					ids[a.Value] = true
				}
				if a.Name.Space == "" {
					if _, dup := attrs[a.Name.Local]; dup {
						return "", ErrRefused
					}
					attrs[a.Name.Local] = a.Value
				}
			}
			switch {
			case len(stack) == 0:
				roots++
				if roots > 1 || e.Name != (xml.Name{Space: protocol, Local: "Response"}) ||
					attrs["Version"] != "2.0" || attrs["Destination"] != acsURL || attrs["InResponseTo"] == "" {
					return "", ErrRefused
				}
				inResponseTo = attrs["InResponseTo"]
			case e.Name.Local == "EncryptedAssertion":
				return "", ErrRefused
			case e.Name.Local == "Assertion":
				if len(stack) != 1 || e.Name.Space != assertion {
					return "", ErrRefused
				}
				assertions++
			case e.Name == (xml.Name{Space: protocol, Local: "StatusCode"}) && len(stack) == 2 &&
				stack[1] == (xml.Name{Space: protocol, Local: "Status"}):
				statuses++
				if attrs["Value"] != success {
					return "", ErrRefused
				}
			}
			stack = append(stack, e.Name)
		}
	}
	if roots != 1 || assertions != 1 || statuses != 1 || len(stack) != 0 {
		return "", ErrRefused
	}
	return inResponseTo, nil
}
