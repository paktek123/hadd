// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package spmetadata writes the SAML 2.0 metadata an administrator gives to
// their identity provider. No SAML auth method exists yet.
package spmetadata

import (
	"encoding/xml"
	"errors"
	"net/url"
)

type descriptor struct {
	XMLName  xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID string   `xml:"entityID,attr"`
	SP       struct {
		Protocols            string `xml:"protocolSupportEnumeration,attr"`
		AuthnRequestsSigned  bool   `xml:"AuthnRequestsSigned,attr"`
		WantAssertionsSigned bool   `xml:"WantAssertionsSigned,attr"`
		ACS                  struct {
			Binding   string `xml:"Binding,attr"`
			Location  string `xml:"Location,attr"`
			Index     int    `xml:"index,attr"`
			IsDefault bool   `xml:"isDefault,attr"`
		} `xml:"AssertionConsumerService"`
	} `xml:"SPSSODescriptor"`
}

// Build returns the metadata document. Signed assertions are always required.
// The assertion consumer service URL must be https.
func Build(entityId, acsURL string) ([]byte, error) {
	if entityId == "" || len(entityId) > 1024 {
		return nil, errors.New("spmetadata: entity id is required and at most 1024 bytes")
	}
	u, err := url.Parse(acsURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("spmetadata: assertion consumer service URL must be an https URL with a host and no user info or fragment")
	}
	d := descriptor{EntityID: entityId}
	d.SP.Protocols = "urn:oasis:names:tc:SAML:2.0:protocol"
	d.SP.WantAssertionsSigned = true
	d.SP.ACS.Binding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	d.SP.ACS.Location = acsURL
	d.SP.ACS.IsDefault = true
	out, err := xml.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, errors.New("spmetadata: could not encode metadata")
	}
	return append([]byte(xml.Header), out...), nil
}
