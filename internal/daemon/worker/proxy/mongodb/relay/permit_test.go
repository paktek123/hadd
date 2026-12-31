// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"strconv"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mongodb/wire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type array []wire.Doc

// encode builds a command; wire.Doc has no arrays, so they are spliced in.
func encode(t *testing.T, d wire.Doc) []byte {
	t.Helper()
	b := []byte{0, 0, 0, 0}
	for _, f := range d {
		var typ byte
		var value []byte
		switch v := f.Value.(type) {
		case array:
			items := wire.Doc{}
			for i, item := range v {
				items = append(items, wire.Field{Name: strconv.Itoa(i), Value: item})
			}
			typ, value = wire.TypeArray, encode(t, items)
		case wire.Doc:
			typ, value = wire.TypeDocument, encode(t, v)
		default:
			one := wire.Doc{{Name: "x", Value: v}}.Encode()
			typ, value = one[4], one[7:len(one)-1]
		}
		b = append(append(append(b, typ), f.Name...), 0)
		b = append(b, value...)
	}
	b = append(b, 0)
	b[0], b[1], b[2], b[3] = byte(len(b)), byte(len(b)>>8), byte(len(b)>>16), byte(len(b)>>24)
	return b
}

type d = wire.Doc

func f(name string, value any) wire.Field { return wire.Field{Name: name, Value: value} }

func on(database string, fields ...wire.Field) d { return append(d(fields), f("$db", database)) }

func aggregate(stages ...d) d {
	return on("app", f("aggregate", "items"), f("pipeline", array(stages)))
}

func stage(name string, value any) d { return d{f(name, value)} }

func namespace(db, coll string) d { return d{f("db", db), f("coll", coll)} }

func permitted(t *testing.T, cmd d, seqs ...string) bool {
	t.Helper()
	els, err := wire.Elements(encode(t, cmd))
	require.NoError(t, err)
	return permit(els, seqs)
}

func TestPermit(t *testing.T) {
	one := int32(1)
	for name, cmd := range map[string]d{
		"find":                  on("app", f("find", "items")),
		"ping on admin":         on("admin", f("ping", one)),
		"list databases":        on("admin", f("listDatabases", one)),
		"rename":                on("admin", f("renameCollection", "app.a"), f("to", "app.b")),
		"get more":              on("app", f("getMore", int64(5)), f("collection", "items")),
		"get more of a listing": on("app", f("getMore", int64(5)), f("collection", "$cmd.listCollections")),
		"kill cursors":          on("app", f("killCursors", "items")),
		"explain":               on("app", f("explain", d{f("find", "items")})),
		"lookup":                aggregate(stage("$lookup", d{f("from", "other"), f("pipeline", array{stage("$match", d{})})})),
		"out":                   aggregate(stage("$out", "copy")),
		"merge":                 aggregate(stage("$merge", d{f("into", namespace("other", "copy")), f("whenMatched", "replace")})),
		"union":                 aggregate(stage("$unionWith", "other")),
		"facet":                 aggregate(stage("$facet", d{f("a", array{stage("$count", "n")})})),
		"database aggregation":  on("app", f("aggregate", one), f("pipeline", array{stage("$documents", d{})})),
		"view":                  on("app", f("create", "v"), f("viewOn", "items"), f("pipeline", array{stage("$match", d{})})),
		"data with odd names":   on("app", f("insert", "items"), f("documents", array{d{f("from", "system.users")}})),
	} {
		assert.True(t, permitted(t, cmd), name)
	}

	for name, cmd := range map[string]d{
		"no database":                 {f("ping", one)},
		"database not a string":       {f("ping", one), f("$db", one)},
		"insert on admin":             on("admin", f("insert", "system.users")),
		"update on admin":             on("admin", f("update", "anything")),
		"delete on admin":             on("admin", f("delete", "system.roles")),
		"find on admin":               on("admin", f("find", "items")),
		"drop admin":                  on("admin", f("dropDatabase", one)),
		"find on config":              on("config", f("find", "items")),
		"find on local":               on("local", f("find", "items")),
		"ping on local":               on("local", f("ping", one)),
		"admin in other case":         on("Admin", f("find", "items")),
		"system collection":           on("app", f("insert", "system.views")),
		"system in other case":        on("app", f("find", "System.users")),
		"collection by id":            on("app", f("find", []byte("0123456789abcdef"))),
		"get more of system":          on("app", f("getMore", int64(5)), f("collection", "system.views")),
		"get more of nothing":         on("app", f("getMore", int64(5))),
		"kill cursors of system":      on("app", f("killCursors", "system.views")),
		"rename from admin":           on("admin", f("renameCollection", "admin.system.users"), f("to", "app.b")),
		"rename to admin":             on("admin", f("renameCollection", "app.a"), f("to", "admin.system.users")),
		"rename to system":            on("admin", f("renameCollection", "app.a"), f("to", "app.system.views")),
		"rename without a database":   on("admin", f("renameCollection", "a"), f("to", "app.b")),
		"rename elsewhere":            on("app", f("renameCollection", "app.a"), f("to", "app.b")),
		"explain of system":           on("app", f("explain", d{f("find", "system.views")})),
		"explain on admin":            on("admin", f("explain", d{f("find", "items")})),
		"explain of another database": on("app", f("explain", d{f("find", "items"), f("$db", "admin")})),
		"explain of a user command":   on("app", f("explain", d{f("createUser", "x")})),
		"explain acting as another":   on("app", f("explain", d{f("find", "items"), f("$audit", d{})})),
		"lookup in admin":             aggregate(stage("$lookup", d{f("from", namespace("admin", "system.users"))})),
		"lookup of system":            aggregate(stage("$lookup", d{f("from", "system.views")})),
		"lookup given twice":          aggregate(stage("$lookup", d{f("from", "ok"), f("from", "system.views")})),
		"nested lookup":               aggregate(stage("$lookup", d{f("from", "a"), f("pipeline", array{stage("$unionWith", "system.views")})})),
		"graph lookup":                aggregate(stage("$graphLookup", d{f("from", "system.views")})),
		"union of system":             aggregate(stage("$unionWith", d{f("coll", "system.views")})),
		"out to admin":                aggregate(stage("$out", namespace("admin", "system.users"))),
		"out to system":               aggregate(stage("$out", "system.views")),
		"out with more":               aggregate(stage("$out", d{f("db", "app"), f("coll", "a"), f("other", one)})),
		"merge into admin":            aggregate(stage("$merge", d{f("into", namespace("admin", "system.users"))})),
		"merge into nothing":          aggregate(stage("$merge", d{})),
		"facet":                       aggregate(stage("$facet", d{f("a", array{stage("$lookup", d{f("from", "system.views")})})})),
		"unknown stage":               aggregate(stage("$currentOp", d{})),
		"two stages in one":           aggregate(d{f("$match", d{}), f("$out", "system.views")}),
		"no pipeline":                 on("app", f("aggregate", "items")),
		"pipeline given twice":        on("app", f("aggregate", "items"), f("pipeline", array{}), f("pipeline", array{})),
		"view of system":              on("app", f("create", "v"), f("viewOn", "system.views")),
		"view reaching system":        on("app", f("collMod", "v"), f("pipeline", array{stage("$unionWith", "system.views")})),
		"database given twice":        {f("find", "items"), f("$db", "app"), f("$db", "admin")},
		"start of a transaction":      on("app", f("insert", "items"), f("startTransaction", true)),
		"in a transaction":            on("app", f("find", "items"), f("autocommit", false)),
		"explain in a transaction":    on("app", f("explain", d{f("find", "items"), f("autocommit", false)})),
		"NUL in the database":         on("app\x00x", f("find", "items")),
		"NUL in the collection":       on("app", f("find", "items\x00x")),
		"NUL in a cursor collection":  on("app", f("getMore", int64(5)), f("collection", "items\x00")),
		"NUL in a rename":             on("admin", f("renameCollection", "app.a"), f("to", "app.b\x00")),
		"NUL in a looked up database": aggregate(stage("$lookup", d{f("from", namespace("app\x00", "a"))})),
		"NUL in an output":            aggregate(stage("$out", "copy\x00")),
	} {
		assert.False(t, permitted(t, cmd), name)
	}
}

func TestPermit_Sequences(t *testing.T) {
	insert := on("app", f("insert", "items"))
	assert.True(t, permitted(t, insert, "documents"))
	assert.True(t, permitted(t, on("app", f("update", "items")), "updates"))
	assert.True(t, permitted(t, on("app", f("delete", "items")), "deletes"))
	for _, name := range []string{"$audit", "$tenant", "$impersonatedUser", "$db", "insert", "updates", "pipeline", ""} {
		assert.False(t, permitted(t, insert, name), name)
	}
	assert.False(t, permitted(t, insert, "documents", "documents"))
	assert.False(t, permitted(t, on("app", f("insert", "items"), f("documents", array{})), "documents"))
	assert.False(t, permitted(t, aggregate(), "pipeline"))
}
