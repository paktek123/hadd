// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package verify verifies the XML signature of a SAML assertion and reads the
// claims from the verified element only. Signatures and canonicalisation are
// handled by goxmldsig; the message types are gosaml2's.
//
// A signature proves who wrote an assertion, not that it may be used now:
// the caller must still check its conditions, the outstanding request and
// replay. No login flow calls this package.
package verify

import (
	"bytes"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
	xrv "github.com/mattermost/xml-roundtrip-validator"
	"github.com/paktek123/hadd/internal/auth/saml/conditions"
	"github.com/paktek123/hadd/internal/auth/saml/response"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

const (
	assertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	dsigNS      = "http://www.w3.org/2000/09/xmldsig#"
)

// ErrRefused is returned for every response that must not be accepted. It says
// nothing about the content.
var ErrRefused = errors.New("saml: assertion refused")

// The only algorithms accepted. SHA-1 is deliberately absent; goxmldsig would
// otherwise accept it.
var (
	signatureMethods = []string{
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
	}
	digestMethods = []string{
		"http://www.w3.org/2001/04/xmlenc#sha256",
		"http://www.w3.org/2001/04/xmldsig-more#sha384",
		"http://www.w3.org/2001/04/xmlenc#sha512",
	}
)

// Result is what a verified assertion says. Every field comes from the signed
// element.
type Result struct {
	ID           string
	Conditions   conditions.Assertion
	NameIDFormat string
	NameID       string
	Attributes   map[string][]string
}

// Assertion verifies the single assertion of a response addressed to acsURL.
// The assertion itself must be signed, with one of certs, the certificates an
// operator stored for the identity provider. A certificate in the response is
// never trusted, and a signature on the response alone is not enough.
func Assertion(doc []byte, acsURL string, certs []*x509.Certificate) (*Result, error) {
	if _, err := response.Check(doc, acsURL); err != nil {
		return nil, ErrRefused
	}
	// Refuse XML that would be read differently when parsed a second time.
	if err := xrv.Validate(bytes.NewReader(doc)); err != nil {
		return nil, ErrRefused
	}
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(doc); err != nil || tree.Root() == nil {
		return nil, ErrRefused
	}
	if !algorithmsAllowed(tree.Root()) {
		return nil, ErrRefused
	}
	var unverified *etree.Element
	for _, c := range tree.Root().ChildElements() {
		if c.Tag == "Assertion" && c.NamespaceURI() == assertionNS {
			unverified = c
		}
	}
	if unverified == nil || !signsItself(unverified) {
		return nil, ErrRefused
	}
	signed, err := validate(unverified, certs)
	if err != nil {
		return nil, ErrRefused
	}
	return read(signed)
}

func algorithmsAllowed(e *etree.Element) bool {
	switch e.Tag {
	case "SignatureMethod":
		if !slices.Contains(signatureMethods, e.SelectAttrValue("Algorithm", "")) {
			return false
		}
	case "DigestMethod":
		if !slices.Contains(digestMethods, e.SelectAttrValue("Algorithm", "")) {
			return false
		}
	}
	for _, c := range e.ChildElements() {
		if !algorithmsAllowed(c) {
			return false
		}
	}
	return true
}

func children(e *etree.Element, ns, tag string) []*etree.Element {
	var out []*etree.Element
	for _, c := range e.ChildElements() {
		if c.Tag == tag && c.NamespaceURI() == ns {
			out = append(out, c)
		}
	}
	return out
}

// signsItself reports whether the element has one signature of its own with
// one reference, to itself.
func signsItself(assertion *etree.Element) bool {
	id := assertion.SelectAttrValue("ID", "")
	sigs := children(assertion, dsigNS, "Signature")
	if id == "" || len(sigs) != 1 {
		return false
	}
	infos := children(sigs[0], dsigNS, "SignedInfo")
	if len(infos) != 1 {
		return false
	}
	refs := children(infos[0], dsigNS, "Reference")
	return len(refs) == 1 && refs[0].SelectAttrValue("URI", "") == "#"+id
}

// validate returns the content the signature covers. Each trusted certificate
// is tried on its own, so that a signature without a certificate works while
// an identity provider rotates its key.
func validate(assertion *etree.Element, certs []*x509.Certificate) (*etree.Element, error) {
	nsCtx, err := etreeutils.NSBuildParentContext(assertion)
	if err != nil {
		return nil, ErrRefused
	}
	detached, err := etreeutils.NSDetatch(nsCtx, assertion)
	if err != nil {
		return nil, ErrRefused
	}
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		v := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
		if signed, err := v.Validate(detached); err == nil && signed != nil {
			return signed, nil
		}
	}
	return nil, ErrRefused
}

// read decodes the verified element. Elements that may only appear once are
// counted first, since the decoder would silently pick one of several.
func read(signed *etree.Element) (*Result, error) {
	for _, tag := range []string{"Issuer", "Subject", "Conditions"} {
		if len(children(signed, assertionNS, tag)) != 1 {
			return nil, ErrRefused
		}
	}
	subject := children(signed, assertionNS, "Subject")[0]
	if len(children(subject, assertionNS, "NameID")) != 1 || len(children(subject, assertionNS, "SubjectConfirmation")) != 1 {
		return nil, ErrRefused
	}
	if len(children(children(subject, assertionNS, "SubjectConfirmation")[0], assertionNS, "SubjectConfirmationData")) != 1 {
		return nil, ErrRefused
	}
	out := etree.NewDocument()
	out.SetRoot(signed.Copy())
	raw, err := out.WriteToBytes()
	if err != nil {
		return nil, ErrRefused
	}
	var a types.Assertion
	if err := xml.Unmarshal(raw, &a); err != nil {
		return nil, ErrRefused
	}
	if a.Version != "2.0" || a.ID == "" || a.Issuer == nil || a.Conditions == nil ||
		a.Subject == nil || a.Subject.NameID == nil || a.Subject.SubjectConfirmation == nil ||
		a.Subject.SubjectConfirmation.SubjectConfirmationData == nil {
		return nil, ErrRefused
	}
	data := a.Subject.SubjectConfirmation.SubjectConfirmationData
	notOnOrAfter, err := earliest(data.NotOnOrAfter, a.Conditions.NotOnOrAfter)
	if err != nil {
		return nil, ErrRefused
	}
	var notBefore time.Time
	if a.Conditions.NotBefore != "" {
		if notBefore, err = time.Parse(time.RFC3339, a.Conditions.NotBefore); err != nil {
			return nil, ErrRefused
		}
	}
	r := &Result{
		ID: a.ID,
		Conditions: conditions.Assertion{
			Issuer:             strings.TrimSpace(a.Issuer.Value),
			ConfirmationMethod: a.Subject.SubjectConfirmation.Method,
			Recipient:          data.Recipient,
			InResponseTo:       data.InResponseTo,
			NotBefore:          notBefore,
			NotOnOrAfter:       notOnOrAfter,
		},
		NameIDFormat: a.Subject.NameID.Format,
		NameID:       a.Subject.NameID.Value,
		Attributes:   map[string][]string{},
	}
	for _, ar := range a.Conditions.AudienceRestrictions {
		var audiences []string
		for _, au := range ar.Audiences {
			audiences = append(audiences, strings.TrimSpace(au.Value))
		}
		r.Conditions.AudienceRestrictions = append(r.Conditions.AudienceRestrictions, audiences)
	}
	for _, statement := range children(signed, assertionNS, "AttributeStatement") {
		for _, attr := range children(statement, assertionNS, "Attribute") {
			name := attr.SelectAttrValue("Name", "")
			for _, v := range children(attr, assertionNS, "AttributeValue") {
				// A value that is itself an element is not a string claim.
				if name != "" && len(v.ChildElements()) == 0 {
					r.Attributes[name] = append(r.Attributes[name], v.Text())
				}
			}
		}
	}
	return r, nil
}

// earliest returns the earlier of the confirmation's expiry, which is
// required, and the conditions' expiry, which is optional.
func earliest(required, optional string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, required)
	if err != nil || optional == "" {
		return t, err
	}
	o, err := time.Parse(time.RFC3339, optional)
	if err != nil {
		return time.Time{}, err
	}
	if o.Before(t) {
		return o, nil
	}
	return t, nil
}
