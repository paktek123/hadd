// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubediscovery

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var dnsName = regexp.MustCompile(`^([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$`)

// object holds the fields of a Service or a Pod that discovery reads.
type object struct {
	Metadata struct {
		Name              string  `json:"name"`
		Namespace         string  `json:"namespace"`
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Type         string   `json:"type"`
		ClusterIPs   []string `json:"clusterIPs"`
		ClusterIP    string   `json:"clusterIP"`
		ExternalName string   `json:"externalName"`
	} `json:"spec"`
	Status struct {
		Phase      string                `json:"phase"`
		PodIP      string                `json:"podIP"`
		PodIPs     []struct{ IP string } `json:"podIPs"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

func (o object) ready() bool {
	if o.Metadata.DeletionTimestamp != nil || o.Status.Phase != "Running" {
		return false
	}
	for _, c := range o.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

// toHost returns the host of an object. ok is false when the object has no
// address to offer. A malformed name or address is an error: the answer cannot
// be trusted.
func toHost(resource Resource, o object) (_ Host, ok bool, _ error) {
	ns, name := o.Metadata.Namespace, o.Metadata.Name
	if !labelName.MatchString(ns) || !dnsName.MatchString(name) {
		return Host{}, false, failf("an object has an invalid name or namespace")
	}
	h := Host{ID: ns + "/" + name, Namespace: ns, Name: name}

	var ips, names []string
	switch resource {
	case Pods:
		if !o.ready() {
			return Host{}, false, nil
		}
		ips = append(ips, o.Status.PodIP)
		for _, p := range o.Status.PodIPs {
			ips = append(ips, p.IP)
		}
	case Services:
		if o.Spec.Type == "ExternalName" {
			names = append(names, o.Spec.ExternalName)
			break
		}
		ips = append(ips, o.Spec.ClusterIP)
		ips = append(ips, o.Spec.ClusterIPs...)
		for _, in := range o.Status.LoadBalancer.Ingress {
			ips = append(ips, in.IP)
			names = append(names, in.Hostname)
		}
	}

	for _, s := range ips {
		// "None" marks a headless Service.
		if s == "" || s == "None" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.Zone() != "" {
			return Host{}, false, failf("an object has an invalid IP address")
		}
		h.IPAddresses = append(h.IPAddresses, ip.String())
	}
	for _, s := range names {
		if s == "" {
			continue
		}
		if len(s) > 253 || !dnsName.MatchString(s) {
			return Host{}, false, failf("an object has an invalid DNS name")
		}
		h.DNSNames = append(h.DNSNames, strings.TrimSuffix(s, "."))
	}
	h.IPAddresses = unique(h.IPAddresses)
	h.DNSNames = unique(h.DNSNames)
	return h, len(h.IPAddresses)+len(h.DNSNames) > 0, nil
}

func unique(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}
