// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package authnrequest builds SAML 2.0 AuthnRequest messages and their HTTP
// Redirect binding URL. Requests are unsigned. No SAML auth method exists yet.
package authnrequest

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"time"
)

const (
	// maxRelayState is the limit of the SAML bindings specification.
	maxRelayState = 80
	postBinding   = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
)

// Params describe the request. All fields are required.
type Params struct {
	Issuer      string // the service provider entity id
	ACSURL      string // where the IdP posts the response
	Destination string // the IdP single sign-on URL
}

type authnRequest struct {
	XMLName                     xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
	ID                          string   `xml:"ID,attr"`
	Version                     string   `xml:"Version,attr"`
	IssueInstant                string   `xml:"IssueInstant,attr"`
	Destination                 string   `xml:"Destination,attr"`
	AssertionConsumerServiceURL string   `xml:"AssertionConsumerServiceURL,attr"`
	ProtocolBinding             string   `xml:"ProtocolBinding,attr"`
	Issuer                      struct {
		XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
		Value   string   `xml:",chardata"`
	}
}

// RedirectURL returns the URL to send the browser to and the id of the
// request. The caller must store the id and require the response to name it in
// InResponseTo. Both URLs must be https.
func RedirectURL(p Params, relayState string, now time.Time) (redirect, id string, err error) {
	if p.Issuer == "" {
		return "", "", errors.New("authnrequest: issuer is required")
	}
	dest, err := httpsURL(p.Destination)
	if err != nil {
		return "", "", fmt.Errorf("authnrequest: destination: %w", err)
	}
	if _, err := httpsURL(p.ACSURL); err != nil {
		return "", "", fmt.Errorf("authnrequest: assertion consumer service URL: %w", err)
	}
	if len(relayState) > maxRelayState {
		return "", "", errors.New("authnrequest: relay state is too long")
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", errors.New("authnrequest: could not read random data")
	}
	// An XML ID must not start with a digit.
	id = "_" + hex.EncodeToString(raw)
	r := authnRequest{
		ID: id, Version: "2.0", IssueInstant: now.UTC().Format("2006-01-02T15:04:05Z"),
		Destination: p.Destination, AssertionConsumerServiceURL: p.ACSURL, ProtocolBinding: postBinding,
	}
	r.Issuer.Value = p.Issuer
	doc, err := xml.Marshal(r)
	if err != nil {
		return "", "", errors.New("authnrequest: could not encode request")
	}
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return "", "", errors.New("authnrequest: could not compress request")
	}
	if _, err := zw.Write(doc); err != nil {
		return "", "", errors.New("authnrequest: could not compress request")
	}
	if err := zw.Close(); err != nil {
		return "", "", errors.New("authnrequest: could not compress request")
	}
	q := dest.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(buf.Bytes()))
	q.Del("RelayState")
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	dest.RawQuery = q.Encode()
	return dest.String(), id, nil
}

func httpsURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("must be an https URL with a host and no user info or fragment")
	}
	return u, nil
}
