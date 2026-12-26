// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package metadata reads the SAML 2.0 metadata of an identity provider. The
// document is configuration supplied by an operator, so the caller must obtain
// it from a source it trusts: its signature is not checked. No SAML auth
// method exists yet.
package metadata

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
)

const (
	maxDocumentLength = 1 << 20
	maxCertificates   = 8
	redirectBinding   = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
)

// ErrInvalid is returned for metadata that cannot be used.
var ErrInvalid = errors.New("saml: invalid identity provider metadata")

// IdP is what a service provider needs to know about an identity provider.
type IdP struct {
	EntityId     string
	SSOURL       string // HTTP-Redirect single sign-on endpoint
	Certificates []*x509.Certificate
}

type entityDescriptor struct {
	XMLName  xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID string   `xml:"entityID,attr"`
	IDP      []struct {
		Keys []struct {
			Use   string   `xml:"use,attr"`
			Certs []string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
		SSO []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleSignOnService"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
}

// Parse reads one EntityDescriptor with exactly one IDPSSODescriptor. A
// document with a DTD is refused. Certificates for encryption only are
// ignored; at least one signing certificate and an https redirect endpoint are
// required.
func Parse(doc []byte) (IdP, error) {
	if len(doc) > maxDocumentLength || refuseDirectives(doc) != nil {
		return IdP{}, ErrInvalid
	}
	var e entityDescriptor
	if err := xml.Unmarshal(doc, &e); err != nil || e.EntityID == "" || len(e.IDP) != 1 {
		return IdP{}, ErrInvalid
	}
	out := IdP{EntityId: e.EntityID}
	for _, s := range e.IDP[0].SSO {
		if s.Binding != redirectBinding {
			continue
		}
		u, err := url.Parse(s.Location)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			return IdP{}, ErrInvalid
		}
		out.SSOURL = s.Location
		break
	}
	for _, k := range e.IDP[0].Keys {
		if k.Use != "" && k.Use != "signing" {
			continue
		}
		for _, c := range k.Certs {
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c), ""))
			if err != nil || len(out.Certificates) >= maxCertificates {
				return IdP{}, ErrInvalid
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return IdP{}, ErrInvalid
			}
			out.Certificates = append(out.Certificates, cert)
		}
	}
	if out.SSOURL == "" || len(out.Certificates) == 0 {
		return IdP{}, ErrInvalid
	}
	return out, nil
}

// refuseDirectives rejects DTDs and requires a single root element.
func refuseDirectives(doc []byte) error {
	d := xml.NewDecoder(bytes.NewReader(doc))
	depth, roots := 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			if roots != 1 {
				return ErrInvalid
			}
			return nil
		}
		if err != nil {
			return ErrInvalid
		}
		switch t.(type) {
		case xml.Directive:
			return ErrInvalid
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
}
