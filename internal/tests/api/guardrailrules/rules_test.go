// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailrules_test drives stored guardrail rules end to end against
// a test controller with the SDK.
package guardrailrules_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/credentials"
	"github.com/paktek123/hadd/api/credentialstores"
	"github.com/paktek123/hadd/api/guardrailrules"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	// The postgres and mysql target types.
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestGuardrailRuleLifecycle(t *testing.T) {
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
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("guardrail-org"))
	require.NoError(t, err)
	project, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName("guardrail-project"))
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

	client := guardrailrules.NewClient(admin)
	item := &guardrailrules.Rule{
		ScopeId:   projectId,
		Name:      "no-reboot",
		MatchKind: "prefix",
		Pattern:   "reboot",
		Action:    "deny",
		TargetIds: []string{target.Item.Id},
		Enabled:   true,
	}

	// The wildcard type grant of the project's admin role does not cover
	// guardrail rules.
	_, err = client.Create(ctx, item)
	require.ErrorContains(t, err, "forbidden")
	_, err = client.List(ctx, projectId)
	require.ErrorContains(t, err, "forbidden")

	roleClient := roles.NewClient(admin)
	role, err := roleClient.Create(ctx, projectId, roles.WithName("guardrail-editors"))
	require.NoError(t, err)
	added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{token.UserId})
	require.NoError(t, err)
	_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version, []string{
		"type=guardrail-rule;actions=create,list",
		"ids=*;type=guardrail-rule;actions=read,update,delete",
	})
	require.NoError(t, err)

	// Settings that no session enforces are refused.
	for name, change := range map[string]func(r *guardrailrules.Rule){
		"unknown action": func(r *guardrailrules.Rule) { r.Action = "allow" },
		"no targets":     func(r *guardrailrules.Rule) { r.TargetIds = nil },
		"no credential":  func(r *guardrailrules.Rule) { r.TargetIds = []string{bare.Item.Id} },
		"unknown target": func(r *guardrailrules.Rule) { r.TargetIds = []string{"tssh_0000000000"} },
		"bad pattern":    func(r *guardrailrules.Rule) { r.MatchKind, r.Pattern = "regexp", "(" },
	} {
		bad := *item
		change(&bad)
		_, err = client.Create(ctx, &bad)
		require.ErrorContains(t, err, "InvalidArgument", name)
	}

	// The SQL Server relay applies no rule, so no rule may name its targets.
	mssql, err := targetClient.Create(ctx, "mssql", projectId, targets.WithName("mssql-db"),
		targets.WithAddress("127.0.0.1"), targets.WithMssqlTargetDefaultPort(1433))
	require.NoError(t, err)
	for _, enabled := range []bool{true, false} {
		onMssql := *item
		onMssql.TargetIds, onMssql.Enabled = []string{mssql.Item.Id}, enabled
		_, err = client.Create(ctx, &onMssql)
		require.ErrorContains(t, err, "InvalidArgument")
	}

	// A database target takes deny rules, and no other kind yet.
	for _, kind := range []string{"postgres", "mysql"} {
		options := []targets.Option{targets.WithName(kind + "-db"), targets.WithAddress("127.0.0.1")}
		if kind == "postgres" {
			options = append(options, targets.WithPostgresTargetDefaultPort(5432))
		} else {
			options = append(options, targets.WithMysqlTargetDefaultPort(3306))
		}
		db, err := targetClient.Create(ctx, kind, projectId, options...)
		require.NoError(t, err)
		onDatabase := *item
		onDatabase.TargetIds = []string{db.Item.Id}
		for _, enabled := range []bool{true, false} {
			review := onDatabase
			review.Action, review.Enabled = "require_review", enabled
			_, err = client.Create(ctx, &review)
			require.ErrorContains(t, err, "InvalidArgument", kind)
		}
		stored, err := client.Create(ctx, &onDatabase)
		require.NoError(t, err, kind)
		assert.Equal(t, []string{db.Item.Id}, stored.Item.TargetIds)
		review := *stored.Item
		review.Action = "require_review"
		_, err = client.Update(ctx, stored.Item.Id, &review)
		require.ErrorContains(t, err, "InvalidArgument", kind)
		// With the target gone the admin may remove the rule.
		_, err = targetClient.Delete(ctx, db.Item.Id)
		require.NoError(t, err)
		_, err = client.Delete(ctx, stored.Item.Id, 1)
		require.NoError(t, err)
	}

	created, err := client.Create(ctx, item)
	require.NoError(t, err)
	assert.EqualValues(t, 1, created.Item.Version)
	id := created.Item.Id

	read, err := client.Read(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "reboot", read.Item.Pattern)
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
	renamed.Name = "no-restart"
	updated, err := client.Update(ctx, id, &renamed)
	require.NoError(t, err)
	assert.EqualValues(t, 2, updated.Item.Version)
	_, err = client.Update(ctx, id, &renamed)
	require.Error(t, err, "a stale version is refused")

	// With the target gone the rule covers nothing the admin can reach.
	_, err = targetClient.Delete(ctx, target.Item.Id)
	require.NoError(t, err)
	_, err = client.Delete(ctx, id, 2)
	require.NoError(t, err)
	_, err = client.Read(ctx, id)
	require.Error(t, err)
}
