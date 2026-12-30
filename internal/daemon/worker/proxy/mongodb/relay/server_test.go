// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// script is what mongosh runs through the relay. It prints one line per check
// and throws, so that mongosh fails, when one does not hold.
const script = `
function check(name, ok) { if (!ok) { throw new Error("failed: " + name) } print("ok " + name) }
function refused(name, command, database = "admin") {
  let code
  try { code = db.getSiblingDB(database).runCommand(command).code } catch (e) { code = e.code }
  check("refused " + name, code === 13)
}
db.items.drop()
check("insert", db.items.insertMany(Array.from({length: 250}, (_, i) => ({n: i}))).acknowledged)
check("find with getMore", db.items.find().batchSize(50).toArray().length === 250)
check("update", db.items.updateOne({n: 1}, {$set: {x: "y"}}).modifiedCount === 1)
check("aggregate", db.items.aggregate([{$match: {x: "y"}}, {$count: "c"}]).toArray()[0].c === 1)
check("delete", db.items.deleteOne({n: 2}).deletedCount === 1)
check("count", db.items.countDocuments() === 249)
check("list collections", db.getCollectionNames().includes("items"))
db.items.createIndex({n: 1}, {unique: true})
let code
try { db.items.insertOne({n: 3}) } catch (e) { code = e.code }
check("server error", code === 11000)
refused("createUser", {createUser: "other", pwd: "not-a-real-password", roles: []})
refused("updateUser", {updateUser: "app", pwd: "not-a-real-password"})
refused("logout", {logout: 1})
check("lookup", db.items.aggregate([{$limit: 1}, {$lookup: {from: "items", localField: "n", foreignField: "n", as: "same"}}]).toArray()[0].same.length === 1)
check("explain", db.items.find({n: 3}).explain().ok === 1)
db.items.aggregate([{$match: {n: 3}}, {$out: "copy"}])
check("out", db.copy.countDocuments() === 1)
db.copy.renameCollection("copy2")
check("rename", db.getCollectionNames().includes("copy2"))
db.copy2.drop()
refused("insert on admin", {insert: "system.users", documents: [{}]})
refused("find on local", {find: "startup_log"}, "local")
refused("system collection", {find: "system.views"}, "app")
refused("out to admin", {aggregate: "items", pipeline: [{$out: {db: "admin", coll: "x"}}], cursor: {}}, "app")
refused("rename to admin", {renameCollection: "app.items", to: "admin.items"})
const users = db.runCommand({connectionStatus: 1}).authInfo.authenticatedUsers
check("signed in as the injected user", users.length === 1 && users[0].user === "app")
db.items.drop()
`

// The relay against a real MongoDB server with TLS, used by the real mongosh
// client. .github/workflows/mongodb-e2e.yml runs it; it is skipped when
// MONGODB_E2E_ADDR is not set.
//
// MONGODB_E2E_MONGOSH is the command that runs mongosh, split at spaces. It
// must reach 127.0.0.1 of this host. The user is "app", defined in "admin", with
// readWrite on the database "app".
func TestRealServer(t *testing.T) {
	addr := os.Getenv("MONGODB_E2E_ADDR")
	if addr == "" {
		t.Skip("MONGODB_E2E_ADDR is not set")
	}
	ca, err := os.ReadFile(os.Getenv("MONGODB_E2E_CA"))
	require.NoError(t, err)

	var mu sync.Mutex
	var records []queryaudit.Record
	var errs []error
	cfg := Config{
		SessionId: "s_1234567890", ConnectionId: "sc_1234567890",
		User: os.Getenv("MONGODB_E2E_USER"), Password: os.Getenv("MONGODB_E2E_PASSWORD"),
		CAPEM: ca, ServerName: os.Getenv("MONGODB_E2E_SERVER_NAME"),
		Dial: func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) },
		Audit: func(_ context.Context, r queryaudit.Record) error {
			mu.Lock()
			defer mu.Unlock()
			records = append(records, r)
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	t.Run("wrong password", func(t *testing.T) {
		client, worker := net.Pipe()
		defer client.Close()
		wrong := cfg
		wrong.Password = "not-the-password"
		assert.ErrorIs(t, Serve(ctx, worker, wrong), ErrServer)
	})

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				// A client may drop a connection at any time, so the errors are
				// only shown when the test fails.
				if err := Serve(ctx, c, cfg); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}()
		}
	}()

	command := strings.Fields(os.Getenv("MONGODB_E2E_MONGOSH"))
	require.NotEmpty(t, command)
	args := append(command[1:], "mongodb://"+l.Addr().String()+"/app?directConnection=true", "--quiet", "--norc", "--eval", script)
	out, err := exec.CommandContext(ctx, command[0], args...).CombinedOutput()

	mu.Lock()
	defer mu.Unlock()
	require.NoError(t, err, "mongosh failed: %s\nrelay errors: %v", out, errs)
	t.Log(string(out))

	outcomes := map[string]int{}
	for _, r := range records {
		outcomes[r.Verb+" "+r.Outcome]++
	}
	for _, want := range []string{
		"insert sent", "insert ok", "insert error", "getMore ok", "update ok", "aggregate ok",
		"delete ok", "createUser refused", "updateUser refused", "logout refused",
	} {
		assert.NotZero(t, outcomes[want], "no %q record in %v", want, outcomes)
	}
}
