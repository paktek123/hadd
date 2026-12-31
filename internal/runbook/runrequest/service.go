// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package runrequest takes a runbook run from its request to its start
// (docs/rfc/runbooks.md). A run is asked for on one ssh session of the
// requester. Its parameter values are stored encrypted, and its approval holds
// only a keyed hash of what was asked for. Every later step works that hash out
// again from the stored values and the current definition, so a run whose
// definition, script, values, session or target has changed is refused.
//
// The runbook API uses a Service; the controller uses the Starter half when a
// worker asks to authorize a connection.
// A session with a run gets that run or no connection.
//
// Errors are those of this package. None carries a value, script text or a
// database error.
package runrequest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/db"
	berrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/libs/crypto"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/approval"
	"github.com/paktek123/hadd/internal/runbook/approvalstore"
	"github.com/paktek123/hadd/internal/runbook/approvalstore/approvaldb"
	"github.com/paktek123/hadd/internal/runbook/paramstore"
	"github.com/paktek123/hadd/internal/runbook/run"
	"github.com/paktek123/hadd/internal/runbook/runaccess"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/paktek123/hadd/internal/util"
)

// Errors returned by Service.
var (
	// ErrForbidden also covers a session or run that does not exist.
	ErrForbidden  = errors.New("runrequest: not permitted")
	ErrRunbook    = errors.New("runrequest: the runbook can not be run on this target")
	ErrParameters = errors.New("runrequest: the runbook refused the parameters")
	ErrExists     = errors.New("runrequest: the session already has a run")
	ErrChanged    = errors.New("runrequest: the run is no longer what was asked for")
	ErrNoRun      = errors.New("runrequest: the session has no run")
	ErrNotUsable  = errors.New("runrequest: the run is not approved or can not start any more")
	ErrFetch      = errors.New("runrequest: could not fetch the pinned script")
	ErrAudit      = errors.New("runrequest: the audit event could not be written; nothing was done")
	ErrStore      = errors.New("runrequest: the run store failed")
)

const (
	// The session must be an ssh session, live, not moderated (the worker runs
	// no runbook on one) and carry no connection but the one named.
	sessionQuery = `
select s.user_id, s.target_id, s.project_id
  from session s
  join target_ssh t on t.public_id = s.target_id
 where s.public_id = @session
   and s.user_id is not null
   and s.project_id is not null
   and s.expiration_time > now()
   and not exists (select 1 from session_state st
                    where st.session_id = s.public_id and st.state in ('canceling', 'terminated'))
   and not exists (select 1 from session_moderation m where m.session_id = s.public_id)
   and not exists (select 1 from session_connection c
                    where c.session_id = s.public_id and c.public_id <> @connection)`

	insertRunQuery = `
insert into runbook_run (approval_id, session_id, runbook_id)
values (@approval, @session, @runbook)`

	runQuery = `
select session_id, runbook_id from runbook_run where approval_id = @approval`

	sessionRunQuery = `
select approval_id from runbook_run where session_id = @session`

	insertStartQuery = `
insert into runbook_run_start (approval_id, worker_id, commit_sha, script_sha256, param_names)
values (@approval, @worker, @commit, @script, @names)`

	finishedRunQuery = `
select st.approval_id, r.runbook_id, st.commit_sha, st.script_sha256, st.param_names, a.requester_id, s.target_id
  from runbook_run r
  join runbook_run_start st on st.approval_id = r.approval_id
  join runbook_approval a on a.public_id = r.approval_id
  join session s on s.public_id = r.session_id
 where r.session_id = @session and st.worker_id = @worker and s.target_id is not null`

	insertFinishQuery = `
insert into runbook_run_finish (approval_id, outcome)
values (@approval, @outcome)
on conflict (approval_id) do nothing`

	refusedQuery = `
select r.runbook_id, a.requester_id, s.target_id
  from runbook_run r
  join runbook_approval a on a.public_id = r.approval_id
  join session s on s.public_id = r.session_id
 where r.session_id = @session and s.target_id is not null`

	approvedQuery = `
select public_id from runbook_approval
 where public_id = @approval and state = 'approved' and expire_time > now()`
)

// Definitions reads runbook definitions.
type Definitions interface {
	Get(ctx context.Context, id string) (runbook.StoredDefinition, error)
}

// Deps are what a Service needs. All of them are required.
type Deps struct {
	Reader      db.Reader
	Writer      db.Writer
	Kms         kms.GetWrapperer
	Definitions Definitions
	// Fetcher reads a script from an operator's repository, named by its
	// identifier.
	Fetcher source.Fetcher
	// Events receives the requested, started and refused events of a run.
	Events runbook.Emitter
	// Access receives the events of who saw and decided a run.
	Access runaccess.Emitter
	// Authorizer says who may decide the runs of a project.
	Authorizer runaccess.Authorizer
}

// Service takes runs from request to start.
type Service struct {
	Deps
	approvals *approvaldb.Repository
	params    *paramstore.Repository
	access    *runaccess.Service
	now       func() time.Time
}

// New returns a Service.
func New(d Deps) (*Service, error) {
	for _, v := range []any{d.Reader, d.Writer, d.Kms, d.Definitions, d.Fetcher, d.Events, d.Access, d.Authorizer} {
		if util.IsNil(v) {
			return nil, ErrStore
		}
	}
	approvals, err := approvaldb.New(d.Reader, d.Writer)
	if err != nil {
		return nil, ErrStore
	}
	params, err := paramstore.New(d.Reader, d.Writer, d.Kms)
	if err != nil {
		return nil, ErrStore
	}
	access, err := runaccess.New(d.Reader, d.Writer, approvals, params, d.Authorizer, d.Access)
	if err != nil {
		return nil, ErrStore
	}
	return &Service{Deps: d, approvals: approvals, params: params, access: access, now: time.Now}, nil
}

type sessionInfo struct{ user, target, project string }

// session returns the session a run may go through. connectionID is the one
// connection it may already have, empty for none.
func (s *Service) session(ctx context.Context, sessionID, connectionID string) (sessionInfo, error) {
	var out sessionInfo
	found, err := s.row(ctx, sessionQuery, []any{sql.Named("session", sessionID), sql.Named("connection", connectionID)}, &out.user, &out.target, &out.project)
	switch {
	case err != nil:
		return sessionInfo{}, err
	case !found:
		return sessionInfo{}, ErrForbidden
	}
	return out, nil
}

func (s *Service) row(ctx context.Context, query string, args []any, dest ...any) (bool, error) {
	rows, err := s.Reader.Query(ctx, query, args)
	if err != nil {
		return false, ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return false, ErrStore
		}
		return false, nil
	}
	if err := rows.Scan(dest...); err != nil {
		return false, ErrStore
	}
	return true, nil
}

// bound is a run checked against the current definition and pinned script.
type bound struct {
	def     runbook.StoredDefinition
	full    runbook.Definition
	params  runbook.Validated
	binding approval.Binding
}

// bind fetches the pinned script of a runbook and binds a run of it in the
// session with the values given.
func (s *Service) bind(ctx context.Context, runbookID, sessionID string, sess sessionInfo, values map[string]string) (bound, error) {
	def, err := s.Definitions.Get(ctx, runbookID)
	switch {
	case errors.Is(err, runbook.ErrNotFound):
		return bound{}, ErrRunbook
	case err != nil:
		return bound{}, ErrStore
	}
	// Only a verified definition of the target's own project runs.
	if def.ScopeId != sess.project || def.Repository == "" || def.ScriptSHA256 == "" {
		return bound{}, ErrRunbook
	}
	script, pin, err := source.Get(ctx, s.Fetcher, def.Repository, def.SourceCommitSHA, def.ScriptPath, source.Limits{})
	if err != nil {
		return bound{}, ErrFetch
	}
	if pin.ScriptSHA256 != def.ScriptSHA256 {
		return bound{}, ErrRunbook
	}
	full := runbook.Definition{
		Name: def.Name, Description: def.Description, Interpreter: def.Interpreter,
		Parameters: def.Parameters, Selector: def.Selector, Script: script,
	}
	compiled, err := runbook.Compile(full)
	if err != nil || !run.Selected(compiled.Selector(), sess.target, sess.project) {
		return bound{}, ErrRunbook
	}
	params, err := compiled.Validate(values)
	if err != nil {
		return bound{}, ErrParameters
	}
	binding, err := approval.Bind(full, pin, approval.Subject{
		RequesterID: sess.user, TargetID: sess.target, SessionID: sessionID, Params: params,
	})
	if err != nil {
		return bound{}, ErrRunbook
	}
	return bound{def: def, full: full, params: params, binding: binding}, nil
}

// fingerprint is the keyed hash an approval holds for a binding: the values in
// it can not be guessed from the database alone. keyID names the version of the
// project's database key, or is empty for the current one.
func (s *Service) fingerprint(ctx context.Context, projectID, keyID string, b approval.Binding) (string, error) {
	var opts []kms.Option
	if keyID != "" {
		opts = append(opts, kms.WithKeyId(keyID))
	}
	wrapper, err := s.Kms.GetWrapper(ctx, projectID, kms.KeyPurposeDatabase, opts...)
	if err != nil {
		return "", ErrStore
	}
	if keyID == "" {
		if keyID, err = wrapper.KeyId(ctx); err != nil || keyID == "" {
			return "", ErrStore
		}
	}
	reader, err := crypto.NewDerivedReader(ctx, wrapper, 32, []byte(keyID), []byte("runbook-approval-fingerprint"))
	if err != nil {
		return "", ErrStore
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return "", ErrStore
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(b.Canonical()))
	return "v1:" + keyID + ":" + hex.EncodeToString(mac.Sum(nil)), nil
}

// Request is one run asked for.
type Request struct {
	UserID, RunbookID, SessionID string
	Params                       map[string]string
	// TTL is how long the request lasts, waiting and approved together. It is
	// at most approvalstore.MaxTTL.
	TTL time.Duration
}

// Request stores a pending run and returns its approval id. The approval, the
// run and the encrypted values are stored together or not at all.
func (s *Service) Request(ctx context.Context, r Request) (string, error) {
	if r.UserID == "" || r.RunbookID == "" || r.SessionID == "" || r.TTL <= 0 || r.TTL > approvalstore.MaxTTL {
		return "", ErrForbidden
	}
	sess, err := s.session(ctx, r.SessionID, "")
	if err != nil {
		return "", err
	}
	if sess.user != r.UserID {
		return "", ErrForbidden
	}
	// Checked before anything is recorded. The insert decides it.
	var taken string
	found, err := s.row(ctx, sessionRunQuery, []any{sql.Named("session", r.SessionID)}, &taken)
	switch {
	case err != nil:
		return "", err
	case found:
		return "", ErrExists
	}
	b, err := s.bind(ctx, r.RunbookID, r.SessionID, sess, r.Params)
	if err != nil {
		return "", err
	}
	print, err := s.fingerprint(ctx, sess.project, "", b.binding)
	if err != nil {
		return "", err
	}
	id, err := db.NewPublicId(ctx, "rbap")
	if err != nil {
		return "", ErrStore
	}
	values := map[string]string{}
	for _, name := range b.params.Names() {
		values[name], _ = b.params.Get(name)
	}
	if err := s.event(ctx, runbook.EventRunRequested, r.RunbookID, r.SessionID, b); err != nil {
		return "", err
	}
	_, err = s.Writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(read db.Reader, w db.Writer) error {
		approvals, err := approvaldb.New(read, w)
		if err != nil {
			return err
		}
		params, err := paramstore.New(read, w, s.Kms)
		if err != nil {
			return err
		}
		if err := approvals.Request(ctx, id, r.UserID, print, r.TTL); err != nil {
			return err
		}
		n, err := w.Exec(ctx, insertRunQuery, []any{sql.Named("approval", id), sql.Named("session", r.SessionID), sql.Named("runbook", r.RunbookID)})
		if berrors.IsUniqueError(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrStore
		}
		return params.Put(ctx, id, sess.project, values)
	})
	switch {
	case err == nil:
		return id, nil
	case errors.Is(err, paramstore.ErrInvalid):
		return "", ErrParameters
	case errors.Is(err, ErrExists):
		return "", ErrExists
	}
	return "", ErrStore
}

// event writes a run event, which names the parameters and holds no value.
func (s *Service) event(ctx context.Context, typ runbook.EventType, runbookID, sessionID string, b bound) error {
	ev, err := runbook.NewEvent(runbook.EventInput{
		Type: typ, RunbookId: runbookID, CommitSHA: b.binding.CommitSHA, ScriptSHA256: b.binding.ScriptHash,
		Params: b.params, PrincipalId: b.binding.RequesterID, TargetId: b.binding.TargetID,
		SessionId: sessionID, Timestamp: s.now().UTC(),
	})
	if err != nil {
		return ErrAudit
	}
	if err := s.Events.Emit(ctx, ev); err != nil {
		return ErrAudit
	}
	return nil
}

// pending is a stored run that is still what was asked for.
type pending struct {
	bound
	runbookID, sessionID, project, fingerprint string
	values                                     map[string]string
}

// load reads a stored run and works out its binding again. The stored values,
// the project they were stored for, the session and the definition must give
// the approved fingerprint.
func (s *Service) load(ctx context.Context, approvalID, connectionID string) (pending, error) {
	p := pending{}
	found, err := s.row(ctx, runQuery, []any{sql.Named("approval", approvalID)}, &p.sessionID, &p.runbookID)
	switch {
	case err != nil:
		return pending{}, err
	case !found:
		return pending{}, ErrForbidden
	}
	// The values of a denied, used or lapsed run are gone.
	p.values, p.project, err = s.params.Get(ctx, approvalID)
	switch {
	case errors.Is(err, paramstore.ErrNotFound):
		return pending{}, ErrNotUsable
	case err != nil:
		return pending{}, ErrStore
	}
	sess, err := s.session(ctx, p.sessionID, connectionID)
	if errors.Is(err, ErrForbidden) {
		return pending{}, ErrNotUsable
	}
	if err != nil {
		return pending{}, err
	}
	if sess.project != p.project {
		return pending{}, ErrChanged
	}
	p.bound, err = s.bind(ctx, p.runbookID, p.sessionID, sess, p.values)
	switch {
	case errors.Is(err, ErrRunbook), errors.Is(err, ErrParameters):
		return pending{}, ErrChanged
	case err != nil:
		return pending{}, err
	}
	p.fingerprint, err = s.approvals.Fingerprint(ctx, approvalID)
	if err != nil {
		return pending{}, ErrStore
	}
	parts := strings.Split(p.fingerprint, ":")
	if len(parts) != 3 {
		return pending{}, ErrChanged
	}
	current, err := s.fingerprint(ctx, sess.project, parts[1], p.binding)
	if err != nil {
		return pending{}, err
	}
	if !hmac.Equal([]byte(current), []byte(p.fingerprint)) {
		return pending{}, ErrChanged
	}
	return p, nil
}

// Starter is the half of a Service that starts approved runs.
type Starter struct{ s *Service }

// NewStarter returns a Starter. It needs no Access and no Authorizer.
func NewStarter(d Deps) (*Starter, error) {
	for _, v := range []any{d.Reader, d.Writer, d.Kms, d.Definitions, d.Fetcher, d.Events} {
		if util.IsNil(v) {
			return nil, ErrStore
		}
	}
	approvals, err := approvaldb.New(d.Reader, d.Writer)
	if err != nil {
		return nil, ErrStore
	}
	params, err := paramstore.New(d.Reader, d.Writer, d.Kms)
	if err != nil {
		return nil, ErrStore
	}
	return &Starter{s: &Service{Deps: d, approvals: approvals, params: params, now: time.Now}}, nil
}

// Start is Service.Start.
func (st *Starter) Start(ctx context.Context, sessionID, connectionID, workerID string) (string, run.Request, error) {
	return st.s.Start(ctx, sessionID, connectionID, workerID)
}

// HasRun reports whether the session was asked to run a runbook. Such a session
// gets its run or nothing, whatever state the run is in.
func (st *Starter) HasRun(ctx context.Context, sessionID string) (bool, error) {
	var id string
	return st.s.row(ctx, sessionRunQuery, []any{sql.Named("session", sessionID)}, &id)
}

// Refused records that a connection of the session's run was refused. The event
// names the commit and script of the definition as it is now, and no parameter.
func (st *Starter) Refused(ctx context.Context, sessionID string) error {
	var runbookID, requester, target string
	found, err := st.s.row(ctx, refusedQuery, []any{sql.Named("session", sessionID)}, &runbookID, &requester, &target)
	switch {
	case err != nil:
		return err
	case !found:
		return ErrNoRun
	}
	def, err := st.s.Definitions.Get(ctx, runbookID)
	if err != nil {
		return ErrStore
	}
	ev, err := runbook.NewEvent(runbook.EventInput{
		Type: runbook.EventRunRejected, RunbookId: runbookID, CommitSHA: def.SourceCommitSHA,
		ScriptSHA256: def.ScriptSHA256, PrincipalId: requester, TargetId: target, SessionId: sessionID,
		Outcome: runbook.OutcomeRejected, Timestamp: st.s.now().UTC(),
	})
	if err != nil {
		return ErrAudit
	}
	if err := st.s.Events.Emit(ctx, ev); err != nil {
		return ErrAudit
	}
	return nil
}

// Parameter is one value of a run as an approver is shown it.
type Parameter struct {
	Name, Value string
	// Default is the definition's default, when HasDefault is true.
	Default    string
	HasDefault bool
}

// View is everything a run is, as its requester and deciders see it.
type View struct {
	ApprovalID, RequesterID, SessionID, TargetID, ProjectID string
	RunbookID, Name, Repository, CommitSHA, ScriptPath      string
	ScriptSHA256                                            string
	Parameters                                              []Parameter
}

// permitted checks that the user may see the run before anything about it is
// worked out, so that an error does not tell another user that it exists.
func (s *Service) permitted(ctx context.Context, userID, approvalID string) error {
	err := s.access.Permitted(ctx, userID, approvalID)
	return accessError(err)
}

func accessError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, runaccess.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, runaccess.ErrAudit):
		return ErrAudit
	case errors.Is(err, runaccess.ErrStore):
		return ErrStore
	}
	return err
}

// Show returns a run and its values, once for each user. It is refused when the
// run is no longer what was asked for, so nobody is shown one thing and asked
// to approve another. The reveal errors of runaccess are returned as they are.
func (s *Service) Show(ctx context.Context, userID, approvalID string) (View, error) {
	if err := s.permitted(ctx, userID, approvalID); err != nil {
		return View{}, err
	}
	p, err := s.load(ctx, approvalID, "")
	if err != nil {
		return View{}, err
	}
	values, err := s.access.Reveal(ctx, userID, approvalID)
	if err != nil {
		return View{}, accessError(err)
	}
	v := View{
		ApprovalID: approvalID, RequesterID: p.binding.RequesterID, SessionID: p.sessionID,
		TargetID: p.binding.TargetID, ProjectID: p.project, RunbookID: p.runbookID,
		Name: p.def.Name, Repository: p.def.Repository, CommitSHA: p.binding.CommitSHA,
		ScriptPath: p.def.ScriptPath, ScriptSHA256: p.binding.ScriptHash,
	}
	for _, def := range p.def.Parameters {
		value, ok := values[def.Name]
		if !ok {
			continue
		}
		v.Parameters = append(v.Parameters, Parameter{Name: def.Name, Value: value, Default: def.Default, HasDefault: def.HasDefault})
	}
	return v, nil
}

// Decide approves or denies a pending run, by the rules of runaccess. A run is
// approved only while it is still what was asked for; it can always be denied.
func (s *Service) Decide(ctx context.Context, userID, approvalID string, approve bool) error {
	if err := s.permitted(ctx, userID, approvalID); err != nil {
		return err
	}
	if approve {
		if _, err := s.load(ctx, approvalID, ""); err != nil {
			return err
		}
	}
	return accessError(s.access.Decide(ctx, userID, approvalID, approve))
}

// Start uses up the approval of the run of a session and returns what to send
// to the worker. connectionID is the connection the run goes over, and the only
// one the session may have. workerID names the worker the run is sent to, the
// only one that may report how it finished. ErrNoRun means the session was not asked to run
// anything; after any other error the connection must be refused.
func (s *Service) Start(ctx context.Context, sessionID, connectionID, workerID string) (string, run.Request, error) {
	var approvalID string
	fail := func(err error) (string, run.Request, error) { return "", run.Request{}, err }
	if sessionID == "" || connectionID == "" || workerID == "" {
		return fail(ErrForbidden)
	}
	found, err := s.row(ctx, sessionRunQuery, []any{sql.Named("session", sessionID)}, &approvalID)
	switch {
	case err != nil:
		return fail(err)
	case !found:
		return fail(ErrNoRun)
	}
	p, err := s.load(ctx, approvalID, connectionID)
	if err != nil {
		return fail(err)
	}
	// So that no start is recorded for a run that was never approved. Consume
	// decides it: of two starts at once, one is refused after its event.
	var approved string
	found, err = s.row(ctx, approvedQuery, []any{sql.Named("approval", approvalID)}, &approved)
	switch {
	case err != nil:
		return fail(err)
	case !found:
		return fail(ErrNotUsable)
	}
	if err := s.event(ctx, runbook.EventRunStarted, p.runbookID, p.sessionID, p.bound); err != nil {
		return fail(err)
	}
	err = s.approvals.Consume(ctx, approvalID, p.binding.RequesterID, p.fingerprint)
	switch {
	case errors.Is(err, approvaldb.ErrStore):
		return fail(ErrStore)
	case err != nil:
		return fail(ErrNotUsable)
	}
	// Without it the run could not be reported as finished, so it is not sent.
	n, err := s.Writer.Exec(ctx, insertStartQuery, []any{
		sql.Named("approval", approvalID), sql.Named("worker", workerID),
		sql.Named("commit", p.binding.CommitSHA), sql.Named("script", p.binding.ScriptHash),
		sql.Named("names", strings.Join(p.params.Names(), " ")),
	})
	if err != nil || n != 1 {
		return fail(ErrStore)
	}
	return approvalID, run.Request{
		Def: p.full, RepoURL: p.def.Repository, Path: p.def.ScriptPath, SHA: p.binding.CommitSHA,
		Params: p.values, Approved: p.binding, RunbookID: p.runbookID, PrincipalID: p.binding.RequesterID,
		TargetID: p.binding.TargetID, TargetScopeID: p.project, SessionID: p.sessionID,
	}, nil
}
