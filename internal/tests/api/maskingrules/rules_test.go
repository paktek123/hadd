// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package maskingrules_test drives stored masking rules end to end against
// a test controller with the SDK.
package maskingrules_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/credentials"
	"github.com/paktek123/hadd/api/credentialstores"
	"github.com/paktek123/hadd/api/maskingrules"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/http"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestMaskingRuleLifecycle(t *testing.T) {
	conf, err := config.DevController()
	require.NoError(t, err)
	tc := controller.NewTestController(t, &controller.TestControllerOpts{
		Config: conf,
		Logger: hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error}),
	})
	ctx := tc.Context()
	admin := tc.Client().Clone()
	token := tc.Token()
	admin.SetToken(token.Token)

	scopeClient := scopes.NewClient(admin)
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("masking-org"))
	require.NoError(t, err)
	project, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName("masking-project"))
	require.NoError(t, err)
	projectId := project.Item.Id

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)
	store, err := credentialstores.NewClient(admin).Create(ctx, "static", projectId)
	require.NoError(t, err)
	cred, err := credentials.NewClient(admin).Create(ctx, "ssh_private_key", store.Item.Id,
		credentials.WithSshPrivateKeyCredentialUsername("ops"),
		credentials.WithSshPrivateKeyCredentialPrivateKey(string(pem.EncodeToMemory(block))))
	require.NoError(t, err)
	targetClient := targets.NewClient(admin)
	target, err := targetClient.Create(ctx, "ssh", projectId,
		targets.WithName("box"), targets.WithSshTargetDefaultPort(22), targets.WithAddress("127.0.0.1"))
	require.NoError(t, err)
	bare, err := targetClient.Create(ctx, "ssh", projectId,
		targets.WithName("bare"), targets.WithSshTargetDefaultPort(22), targets.WithAddress("127.0.0.1"))
	require.NoError(t, err)
	plain, err := targetClient.Create(ctx, "tcp", projectId,
		targets.WithName("plain"), targets.WithTcpTargetDefaultPort(22), targets.WithAddress("127.0.0.1"))
	require.NoError(t, err)
	host, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostKey, err := ssh.NewPublicKey(host)
	require.NoError(t, err)
	keyed, err := targetClient.Update(ctx, target.Item.Id, target.Item.Version,
		targets.WithSshTargetHostKeyPolicyKeys([]string{string(ssh.MarshalAuthorizedKey(hostKey))}))
	require.NoError(t, err)
	_, err = targetClient.AddCredentialSources(ctx, keyed.Item.Id, keyed.Item.Version,
		targets.WithInjectedApplicationCredentialSourceIds([]string{cred.Item.Id}))
	require.NoError(t, err)

	client := maskingrules.NewClient(admin)
	item := &maskingrules.Rule{
		ScopeId:   projectId,
		Name:      "no-ssn",
		Detector:  "us_ssn",
		TargetIds: []string{target.Item.Id},
		Enabled:   true,
	}

	// The wildcard type grant of the project's admin role does not cover
	// masking rules.
	_, err = client.Create(ctx, item)
	require.ErrorContains(t, err, "forbidden")
	_, err = client.List(ctx, projectId)
	require.ErrorContains(t, err, "forbidden")

	roleClient := roles.NewClient(admin)
	role, err := roleClient.Create(ctx, projectId, roles.WithName("masking-editors"))
	require.NoError(t, err)
	added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{token.UserId})
	require.NoError(t, err)
	_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version, []string{
		"type=masking-rule;actions=create,list",
		"ids=*;type=masking-rule;actions=read,update,delete",
	})
	require.NoError(t, err)

	// Settings that no session enforces are refused.
	for name, change := range map[string]func(r *maskingrules.Rule){
		"unknown detector":  func(r *maskingrules.Rule) { r.Detector = "phone" },
		"regex on built-in": func(r *maskingrules.Rule) { r.Regex = "a+" },
		"no targets":        func(r *maskingrules.Rule) { r.TargetIds = nil },
		"no credential":     func(r *maskingrules.Rule) { r.TargetIds = []string{bare.Item.Id} },
		"unknown target":    func(r *maskingrules.Rule) { r.TargetIds = []string{"tssh_0000000000"} },
		"bad pattern":       func(r *maskingrules.Rule) { r.Detector, r.Regex = "regex", "(" },
		"tcp target":        func(r *maskingrules.Rule) { r.TargetIds = []string{plain.Item.Id} },
	} {
		bad := *item
		change(&bad)
		_, err = client.Create(ctx, &bad)
		require.ErrorContains(t, err, "InvalidArgument", name)
	}

	created, err := client.Create(ctx, item)
	require.NoError(t, err)
	assert.EqualValues(t, 1, created.Item.Version)
	id := created.Item.Id

	read, err := client.Read(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "us_ssn", read.Item.Detector)
	assert.Equal(t, []string{target.Item.Id}, read.Item.TargetIds)

	list, err := client.List(ctx, projectId)
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	assert.Equal(t, id, list.Items[0].Id)

	// The admin can authorize sessions on the target, so may not weaken the
	// rule.
	weaker := *read.Item
	weaker.Enabled = false
	_, err = client.Update(ctx, id, &weaker)
	require.ErrorContains(t, err, "PermissionDenied")
	_, err = client.Delete(ctx, id, 1)
	require.ErrorContains(t, err, "PermissionDenied")

	renamed := *read.Item
	renamed.Name, renamed.Replacement = "ssn", "[ssn]"
	updated, err := client.Update(ctx, id, &renamed)
	require.NoError(t, err)
	assert.EqualValues(t, 2, updated.Item.Version)
	_, err = client.Update(ctx, id, &renamed)
	require.Error(t, err, "a stale version is refused")

	// An http target masks too, and a rule on it is accepted.
	web, err := targetClient.Create(ctx, "http", projectId,
		targets.WithName("web"), targets.WithHttpTargetDefaultPort(443), targets.WithAddress("127.0.0.1"))
	require.NoError(t, err)
	onWeb := *item
	onWeb.Name, onWeb.TargetIds = "web-email", []string{web.Item.Id}
	onWeb.Detector = "email"
	webRule, err := client.Create(ctx, &onWeb)
	require.NoError(t, err)
	assert.Equal(t, "email", webRule.Item.Detector)

	// With the target gone the rule covers nothing the admin can reach.
	_, err = targetClient.Delete(ctx, target.Item.Id)
	require.NoError(t, err)
	_, err = client.Delete(ctx, id, 2)
	require.NoError(t, err)
	_, err = client.Read(ctx, id)
	require.Error(t, err)
}
