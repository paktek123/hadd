// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func peHCL(body string) string { return "policy_engine {\n" + body + "\n}\n" }

const peBase = `authorizer_id = "opa"
url = "https://pdp.example.com/CANARYPATH"
secret = "env://PDP_SECRET"`

func TestParsePolicyEngine_Valid(t *testing.T) {
	c, err := Parse(peHCL(peBase + "\ntimeout = \"1s\"\ncache_ttl = \"2s\""))
	require.NoError(t, err)
	require.NotNil(t, c.PolicyEngine)
	assert.Equal(t, "opa", c.PolicyEngine.AuthorizerID)
	assert.Equal(t, time.Second, c.PolicyEngine.Timeout)
	assert.Equal(t, 2*time.Second, c.PolicyEngine.CacheTTL)
	assert.NotContains(t, fmt.Sprintf("%v %#v", *c.PolicyEngine, c.PolicyEngine), "CANARYPATH")

	c, err = Parse(`controller { name = "c" }`)
	require.NoError(t, err)
	assert.Nil(t, c.PolicyEngine)
}

func TestParsePolicyEngine_Rejected(t *testing.T) {
	cases := map[string]string{
		"fail_open":      peBase + "\nfail_open = true",
		"skip_verify":    peBase + "\nskip_verify = true",
		"tls option":     peBase + "\ntls_min_version = \"1.0\"",
		"unknown key":    peBase + "\nbogus = 1",
		"http":           "authorizer_id = \"opa\"\nurl = \"http://pdp.example.com/CANARYPATH\"\nsecret = \"env://X\"",
		"userinfo":       "authorizer_id = \"opa\"\nurl = \"https://u:p@pdp.example.com/CANARYPATH\"\nsecret = \"env://X\"",
		"inline secret":  "authorizer_id = \"opa\"\nurl = \"https://pdp.example.com/x\"\nsecret = \"CANARYSECRETVALUE0123456789\"",
		"missing secret": "authorizer_id = \"opa\"\nurl = \"https://pdp.example.com/x\"",
		"missing id":     "url = \"https://pdp.example.com/x\"\nsecret = \"env://X\"",
		"bad timeout":    peBase + "\ntimeout = \"abc\"",
		"timeout high":   peBase + "\ntimeout = \"1h\"",
		"cache high":     peBase + "\ncache_ttl = \"1h\"",

		"cidr not list":  peBase + "\nallow_private_cidrs = 5",
		"cidr invalid":   peBase + "\nallow_private_cidrs = [\"10.0.0.1\"]",
		"cidr empty":     peBase + "\nallow_private_cidrs = [\"\"]",
		"cidr wildcard":  peBase + "\nallow_private_cidrs = [\"0.0.0.0/0\"]",
		"cidr metadata":  peBase + "\nallow_private_cidrs = [\"169.254.169.254/32\"]",
		"cidr v6 md":     peBase + "\nallow_private_cidrs = [\"fd00:ec2::254/128\"]",
		"cidr public":    peBase + "\nallow_private_cidrs = [\"8.8.8.0/24\"]",
		"one bad of two": peBase + "\nallow_private_cidrs = [\"10.0.0.0/8\", \"::/0\"]",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(peHCL(body))
			require.Error(t, err)
			for _, leak := range []string{"CANARYPATH", "CANARYSECRETVALUE", "u:p@"} {
				assert.NotContains(t, err.Error(), leak)
			}
		})
	}
	_, err := Parse(peHCL(peBase) + peHCL(peBase))
	require.Error(t, err, "two blocks")
}

func TestParsePolicyEngine_AllowPrivateCIDRs(t *testing.T) {
	c, err := Parse(peHCL(peBase))
	require.NoError(t, err)
	assert.Empty(t, c.PolicyEngine.AllowPrivateCIDRs, "nothing is allowed by default")

	c, err = Parse(peHCL(peBase + "\nallow_private_cidrs = [\"127.0.0.1/32\", \"10.20.0.0/16\"]"))
	require.NoError(t, err)
	assert.Equal(t, []string{"127.0.0.1/32", "10.20.0.0/16"}, c.PolicyEngine.AllowPrivateCIDRs)
}
