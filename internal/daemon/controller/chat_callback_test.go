// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/paktek123/hadd/internal/notify/sender"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	chatTestTenant = "11111111-1111-1111-1111-111111111111"
	chatTestPerson = "22222222-2222-2222-2222-222222222222"
)

func TestChatCallbackDecides(t *testing.T) {
	c := event.TestEventerConfig(t, t.Name())
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(testLogger(t, lock), lock, t.Name(), event.WithEventerConfig(&c.EventerConfig)))
	t.Cleanup(func() { event.TestResetSystEventer(t) })

	key := []byte("0123456789abcdef0123456789abcdef")
	t.Setenv("CHAT_TEST_TOKEN", base64.StdEncoding.EncodeToString(key))
	t.Setenv("CHAT_TEST_WEBHOOK", "0123456789abcdef0123456789abcdef")

	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iamRepo)
	requester := iam.TestUser(t, iamRepo, "global")
	approver := iam.TestUser(t, iamRepo, "global")
	const held = "ids=ttcp_1234567890;actions=authorize-session"
	role := iam.TestRole(t, conn, proj.PublicId)
	iam.TestRoleGrant(t, conn, role.PublicId, held)
	iam.TestRoleGrant(t, conn, role.PublicId, "ids=*;type=access-request;actions=approve,deny")
	iam.TestUserRole(t, conn, role.PublicId, approver.PublicId)

	notifiers := []sender.Destination{{Name: "reviewers", Type: sender.TypeTeams, URL: "https://teams.example.com/hook", SecretRef: "env://CHAT_TEST_WEBHOOK"}}
	cfg := config.ChatCallback{
		Name: "reviewers", Provider: identity.Teams, Notifier: "reviewers", SecretRef: "env://CHAT_TEST_TOKEN",
		Users: []identity.Entry{{Provider: identity.Teams, Workspace: chatTestTenant, ChatUser: chatTestPerson, UserID: approver.PublicId}},
	}
	ar := &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }

	// A callback that cannot be built leaves the whole API unregistered.
	for name, change := range map[string]func(*config.ChatCallback){
		"unknown notifier": func(c *config.ChatCallback) { c.Notifier = "other" },
		"missing secret":   func(c *config.ChatCallback) { c.SecretRef = "env://CHAT_TEST_UNSET" },
		"bad token":        func(c *config.ChatCallback) { c.SecretRef = "env://CHAT_TEST_WEBHOOK_BAD" },
	} {
		bad := cfg
		change(&bad)
		chat := &chatCallbacks{configs: []config.ChatCallback{bad}, iamRepoFn: iamRepoFn}
		srv, _ := buildAccessRequestServer(ctx, rw, testKms, ar, notifiers, chat)
		assert.Nil(t, srv, name)
		assert.Empty(t, chat.handlers, name)
	}

	// Without audit events a decision would leave no record.
	off := event.TestEventerConfig(t, t.Name())
	off.EventerConfig.AuditEnabled = false
	offEventer, err := event.NewEventer(testLogger(t, lock), lock, t.Name(), off.EventerConfig)
	require.NoError(t, err)
	offCtx, err := event.NewEventerContext(ctx, offEventer)
	require.NoError(t, err)
	unaudited := &chatCallbacks{configs: []config.ChatCallback{cfg}, iamRepoFn: iamRepoFn}
	refused, _ := buildAccessRequestServer(offCtx, rw, testKms, ar, notifiers, unaudited)
	assert.Nil(t, refused)
	assert.Empty(t, unaudited.handlers)

	chat := &chatCallbacks{configs: []config.ChatCallback{cfg}, iamRepoFn: iamRepoFn}
	srv, sweeper := buildAccessRequestServer(ctx, rw, testKms, ar, notifiers, chat)
	require.NotNil(t, srv)
	h := chat.handlers["/v1/chat-callbacks/reviewers"]
	require.NotNil(t, h)

	id, err := db.NewPublicId(ctx, "ar")
	require.NoError(t, err)
	req, err := accessrequest.New(accessrequest.SystemClock{}, id, requester.PublicId, proj.PublicId, []string{held}, "why", time.Hour)
	require.NoError(t, err)
	req.GrantHash = accessrequest.GrantHash(req.Grants)
	_, err = sweeper.Repo.Create(ctx, req)
	require.NoError(t, err)

	n := 0
	send := func(command string) string {
		n++
		body := fmt.Sprintf(`{"type":"message","id":"%d","timestamp":%q,"text":"<at>hadd</at> %s %s",`+
			`"from":{"aadObjectId":%q},"channelData":{"tenant":{"id":%q}}}`,
			n, time.Now().UTC().Format(time.RFC3339), command, id, chatTestPerson, chatTestTenant)
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(body))
		r := httptest.NewRequest(http.MethodPost, "/v1/chat-callbacks/reviewers", strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Authorization", "HMAC "+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		require.Equal(t, http.StatusOK, w.Code)
		return w.Body.String()
	}
	state := func() accessrequest.State {
		got, err := sweeper.Repo.Get(ctx, id)
		require.NoError(t, err)
		return got.State
	}

	// Not delivered to this destination in full, so it cannot be approved.
	assert.Contains(t, send("approve"), "not permitted")
	assert.Equal(t, accessrequest.StatePending, state())

	chat.shown["reviewers"].add(id)
	assert.Contains(t, send("approve"), "was recorded")
	assert.Equal(t, accessrequest.StateApproved, state())
}

// A Slack button press, signed as Slack signs it, decides the request.
func TestSlackChatCallbackDecides(t *testing.T) {
	c := event.TestEventerConfig(t, t.Name())
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(testLogger(t, lock), lock, t.Name(), event.WithEventerConfig(&c.EventerConfig)))
	t.Cleanup(func() { event.TestResetSystEventer(t) })

	const signing = "0123456789abcdef0123456789abcdef"
	t.Setenv("CHAT_TEST_SIGNING", signing)
	t.Setenv("CHAT_TEST_WEBHOOK", signing)

	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iamRepo)
	requester := iam.TestUser(t, iamRepo, "global")
	approver := iam.TestUser(t, iamRepo, "global")
	const held = "ids=ttcp_1234567890;actions=authorize-session"
	role := iam.TestRole(t, conn, proj.PublicId)
	iam.TestRoleGrant(t, conn, role.PublicId, held)
	iam.TestRoleGrant(t, conn, role.PublicId, "ids=*;type=access-request;actions=approve,deny")
	iam.TestUserRole(t, conn, role.PublicId, approver.PublicId)

	chat := &chatCallbacks{
		configs: []config.ChatCallback{{
			Name: "reviewers", Provider: identity.Slack, Notifier: "reviewers", SecretRef: "env://CHAT_TEST_SIGNING",
			Users: []identity.Entry{{Provider: identity.Slack, Workspace: "T0001", ChatUser: "U0001", UserID: approver.PublicId}},
		}},
		iamRepoFn: func() (*iam.Repository, error) { return iamRepo, nil },
	}
	srv, sweeper := buildAccessRequestServer(ctx, rw, testKms, &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour},
		[]sender.Destination{{Name: "reviewers", Type: sender.TypeSlack, URL: "https://slack.example.com/hook", SecretRef: "env://CHAT_TEST_WEBHOOK"}}, chat)
	require.NotNil(t, srv)
	h := chat.handlers["/v1/chat-callbacks/reviewers"]
	require.NotNil(t, h)

	id, err := db.NewPublicId(ctx, "ar")
	require.NoError(t, err)
	req, err := accessrequest.New(accessrequest.SystemClock{}, id, requester.PublicId, proj.PublicId, []string{held}, "why", time.Hour)
	require.NoError(t, err)
	req.GrantHash = accessrequest.GrantHash(req.Grants)
	_, err = sweeper.Repo.Create(ctx, req)
	require.NoError(t, err)
	chat.shown["reviewers"].add(id)

	press := func(secret string) int {
		body := url.Values{"payload": {fmt.Sprintf(
			`{"type":"block_actions","team":{"id":"T0001"},"user":{"id":"U0001"},"actions":[{"action_id":"hadd_approve","value":%q}]}`, id)}}.Encode()
		stamp := fmt.Sprint(time.Now().Unix())
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("v0:" + stamp + ":" + body))
		r := httptest.NewRequest(http.MethodPost, "/v1/chat-callbacks/reviewers", strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("X-Slack-Request-Timestamp", stamp)
		r.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	state := func() accessrequest.State {
		got, err := sweeper.Repo.Get(ctx, id)
		require.NoError(t, err)
		return got.State
	}
	assert.Equal(t, http.StatusUnauthorized, press("another-secret-another-secret-32"))
	assert.Equal(t, accessrequest.StatePending, state())
	assert.Equal(t, http.StatusOK, press(signing))
	assert.Equal(t, accessrequest.StateApproved, state())
}

func TestShownRequestsIsBounded(t *testing.T) {
	s := &shownRequests{}
	for i := 0; i <= maxShown; i++ {
		s.add(fmt.Sprint(i))
	}
	s.add("1")
	assert.False(t, s.has(context.Background(), "0"))
	assert.True(t, s.has(context.Background(), "1"))
	assert.True(t, s.has(context.Background(), fmt.Sprint(maxShown)))
	assert.Len(t, s.ids, maxShown)
}
