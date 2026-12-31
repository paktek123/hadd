// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"slices"
	"strings"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mongodb/wire"
)

// What a command may do is decided here: which command it is, which database
// and collections it works on, and, for a pipeline, what each stage reaches.
// Anything not understood is refused.

// target says what the value of a command names.
type target int

const (
	// noCollection commands work on a database or the server.
	noCollection target = iota + 1
	// oneCollection commands name a collection.
	oneCollection
	// aggregation names a collection, or 1 for the database.
	aggregation
	// cursorRead names its collection in the field "collection".
	cursorRead
	// rename names two namespaces, "database.collection".
	rename
	// explanation holds another command.
	explanation
)

// allowed are the commands that may be passed to the server.
var allowed = map[string]target{
	"aggregate": aggregation, "buildInfo": noCollection, "buildinfo": noCollection,
	"collMod": oneCollection, "collStats": oneCollection, "connectionStatus": noCollection,
	"count": oneCollection, "create": oneCollection, "createIndexes": oneCollection,
	"dbStats": noCollection, "delete": oneCollection, "distinct": oneCollection,
	"drop": oneCollection, "dropDatabase": noCollection, "dropIndexes": oneCollection,
	"endSessions": noCollection, "explain": explanation, "find": oneCollection,
	"findAndModify": oneCollection, "getMore": cursorRead, "insert": oneCollection,
	"killCursors": oneCollection, "listCollections": noCollection, "listDatabases": noCollection,
	"listIndexes": oneCollection, "ping": noCollection, "renameCollection": rename,
	"update": oneCollection,
}

// onAdmin are the only commands passed on for the admin database.
var onAdmin = map[string]bool{
	"buildInfo": true, "buildinfo": true, "connectionStatus": true, "endSessions": true,
	"listDatabases": true, "ping": true, "renameCollection": true,
}

var explainable = map[string]bool{
	"aggregate": true, "count": true, "delete": true, "distinct": true, "find": true,
	"findAndModify": true, "update": true,
}

// sequences are the only document sequences a command may carry.
var sequences = map[string]string{"insert": "documents", "update": "updates", "delete": "deletes"}

// plainStages read and change only the documents that reach them. Stages that
// name other collections are checked in pipelineAllowed. No other stage is
// passed on.
var plainStages = map[string]bool{
	"$addFields": true, "$bucket": true, "$bucketAuto": true, "$collStats": true, "$count": true,
	"$densify": true, "$documents": true, "$fill": true, "$geoNear": true, "$group": true,
	"$indexStats": true, "$limit": true, "$match": true, "$project": true, "$redact": true,
	"$replaceRoot": true, "$replaceWith": true, "$sample": true, "$set": true,
	"$setWindowFields": true, "$skip": true, "$sort": true, "$sortByCount": true, "$unset": true,
	"$unwind": true,
}

// maxDepth bounds how far pipelines may be nested.
const maxDepth = 32

// refusedFields are fields that ask the server to act as someone else.
var refusedFields = []string{"$audit", "$tenant", "$impersonat"}

// transactionFields put a command in a transaction, which is not supported.
var transactionFields = []string{"startTransaction", "autocommit"}

// permit reports whether the command made of the body fields els and the
// document sequences seqs may be passed on.
func permit(els []wire.Element, seqs []string) bool {
	if len(els) == 0 || !fieldsAllowed(els) {
		return false
	}
	name := els[0].Name
	var seen []string
	for _, s := range seqs {
		if s != sequences[name] || s == "" || slices.Contains(seen, s) ||
			slices.ContainsFunc(els, func(e wire.Element) bool { return e.Name == s }) {
			return false
		}
		seen = append(seen, s)
	}
	db, ok := field(els, "$db")
	if !ok {
		return false
	}
	database, ok := db.Str()
	return ok && permitOn(database, els)
}

// fieldsAllowed refuses a name given twice, as it is not known which one the
// server reads, fields that change who the command runs as and transaction
// fields.
func fieldsAllowed(els []wire.Element) bool {
	names := map[string]bool{}
	for _, e := range els {
		if names[e.Name] || slices.Contains(transactionFields, e.Name) || slices.ContainsFunc(refusedFields, func(f string) bool { return strings.HasPrefix(e.Name, f) }) {
			return false
		}
		names[e.Name] = true
	}
	return true
}

func field(els []wire.Element, name string) (wire.Element, bool) {
	for _, e := range els {
		if e.Name == name {
			return e, true
		}
	}
	return wire.Element{}, false
}

// databaseAllowed refuses the databases that hold the server's own data.
func databaseAllowed(name string) bool {
	if name == "" || strings.HasPrefix(name, "$") || strings.ContainsAny(name, ".\x00") {
		return false
	}
	for _, own := range []string{"admin", "config", "local"} {
		if strings.EqualFold(name, own) {
			return false
		}
	}
	return true
}

// collectionAllowed refuses the collections that hold the server's own data.
func collectionAllowed(name string) bool {
	return name != "" && !strings.HasPrefix(name, "$") && !strings.ContainsRune(name, 0) && !strings.HasPrefix(strings.ToLower(name), "system.")
}

// collectionValue reports whether e is the name of an allowed collection. A
// collection given in another way, such as by its UUID, is refused.
func collectionValue(e wire.Element) bool {
	name, ok := e.Str()
	return ok && collectionAllowed(name)
}

// cursorCollection also allows the names the server gives the cursors of
// commands on a whole database.
func cursorCollection(e wire.Element) bool {
	name, ok := e.Str()
	return ok && (name == "$cmd.aggregate" || name == "$cmd.listCollections" || collectionAllowed(name))
}

func namespaceValue(e wire.Element) bool {
	ns, ok := e.Str()
	if !ok {
		return false
	}
	database, collection, ok := strings.Cut(ns, ".")
	return ok && databaseAllowed(database) && collectionAllowed(collection)
}

// permitOn checks a command against the database it runs on.
func permitOn(database string, els []wire.Element) bool {
	name := els[0].Name
	kind := allowed[name]
	if kind == 0 {
		return false
	}
	if strings.EqualFold(database, "admin") {
		if database != "admin" || !onAdmin[name] {
			return false
		}
	} else if !databaseAllowed(database) || kind == rename {
		return false
	}
	switch kind {
	case noCollection:
		return true
	case oneCollection:
		if name == "killCursors" {
			return cursorCollection(els[0])
		}
		if !collectionValue(els[0]) {
			return false
		}
		if name == "create" || name == "collMod" {
			if view, ok := field(els, "viewOn"); ok && !collectionValue(view) {
				return false
			}
			if p, ok := field(els, "pipeline"); ok && !pipelineAllowed(p, 0) {
				return false
			}
		}
		return true
	case aggregation:
		if n, ok := els[0].Int(); (!ok || n != 1) && !collectionValue(els[0]) {
			return false
		}
		p, ok := field(els, "pipeline")
		return ok && pipelineAllowed(p, 0)
	case cursorRead:
		c, ok := field(els, "collection")
		return ok && cursorCollection(c)
	case rename:
		to, ok := field(els, "to")
		return ok && namespaceValue(els[0]) && namespaceValue(to)
	case explanation:
		if els[0].Type != wire.TypeDocument {
			return false
		}
		inner, err := wire.Elements(els[0].Value)
		if err != nil || len(inner) == 0 || !explainable[inner[0].Name] || !fieldsAllowed(inner) {
			return false
		}
		if db, ok := field(inner, "$db"); ok {
			if other, ok := db.Str(); !ok || other != database {
				return false
			}
		}
		return permitOn(database, inner)
	}
	return false
}

// pipelineAllowed walks the stages of a pipeline. Every occurrence of a field
// that names a collection is checked.
func pipelineAllowed(p wire.Element, depth int) bool {
	if p.Type != wire.TypeArray || depth > maxDepth {
		return false
	}
	stages, err := wire.Elements(p.Value)
	if err != nil {
		return false
	}
	for _, stage := range stages {
		if stage.Type != wire.TypeDocument {
			return false
		}
		els, err := wire.Elements(stage.Value)
		if err != nil || len(els) != 1 {
			return false
		}
		s := els[0]
		switch s.Name {
		case "$lookup", "$graphLookup":
			if !stageAllowed(s, depth, "from") {
				return false
			}
		case "$unionWith":
			if !collectionValue(s) && !stageAllowed(s, depth, "coll") {
				return false
			}
		case "$out":
			if !collectionValue(s) && !namespaceDocument(s) {
				return false
			}
		case "$merge":
			if !collectionValue(s) && !mergeAllowed(s, depth) {
				return false
			}
		case "$facet":
			if s.Type != wire.TypeDocument {
				return false
			}
			facets, err := wire.Elements(s.Value)
			if err != nil {
				return false
			}
			for _, f := range facets {
				if !pipelineAllowed(f, depth+1) {
					return false
				}
			}
		default:
			if !plainStages[s.Name] {
				return false
			}
		}
	}
	return true
}

// namespaceDocument checks a {db, coll} document.
func namespaceDocument(e wire.Element) bool {
	if e.Type != wire.TypeDocument {
		return false
	}
	els, err := wire.Elements(e.Value)
	if err != nil || !fieldsAllowed(els) {
		return false
	}
	named := false
	for _, f := range els {
		switch f.Name {
		case "db":
			if name, ok := f.Str(); !ok || !databaseAllowed(name) {
				return false
			}
		case "coll":
			if !collectionValue(f) {
				return false
			}
			named = true
		default:
			return false
		}
	}
	return named
}

// stageAllowed checks a stage that names a collection in the field from, which
// may also be a {db, coll} document, and may hold a pipeline of its own.
func stageAllowed(stage wire.Element, depth int, from string) bool {
	if stage.Type != wire.TypeDocument {
		return false
	}
	els, err := wire.Elements(stage.Value)
	if err != nil || !fieldsAllowed(els) {
		return false
	}
	for _, f := range els {
		switch f.Name {
		case from:
			if !collectionValue(f) && !namespaceDocument(f) {
				return false
			}
		case "db":
			if name, ok := f.Str(); !ok || !databaseAllowed(name) {
				return false
			}
		case "pipeline":
			if !pipelineAllowed(f, depth+1) {
				return false
			}
		}
	}
	return true
}

func mergeAllowed(stage wire.Element, depth int) bool {
	if stage.Type != wire.TypeDocument {
		return false
	}
	els, err := wire.Elements(stage.Value)
	if err != nil || !fieldsAllowed(els) {
		return false
	}
	named := false
	for _, f := range els {
		switch f.Name {
		case "into":
			if !collectionValue(f) && !namespaceDocument(f) {
				return false
			}
			named = true
		case "whenMatched":
			// A string names an action; an array is a pipeline.
			if f.Type != wire.TypeString && !pipelineAllowed(f, depth+1) {
				return false
			}
		}
	}
	return named
}
