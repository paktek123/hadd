// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package observing decides on the controller who may watch a live session, and
// issues and confirms the tokens observers present to workers
// (docs/rfc/live-sessions.md). Every decision is made again at each
// confirmation, so that a removed grant ends an observation.
package observing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
)

const (
	// maxLifetime is the longest a token works, however long the session is.
	maxLifetime = 8 * time.Hour
	// firstUseWithin is how long after its issue a token must reach a worker.
	firstUseWithin = time.Minute
	// moderatorLasts is how long a moderator counts as attached after the
	// worker last said so. Workers say so every 15 seconds.
	moderatorLasts = 30 * time.Second
	// confirmationLasts is how long one confirmation is good for. The worker
	// asks again well before.
	confirmationLasts = 45 * time.Second
)

// Service issues and confirms observation tokens.
type Service struct {
	reader   db.Reader
	writer   db.Writer
	sessions session.RepositoryFactory
	targets  target.RepositoryFactory
	iamRepo  iam.IamRepoFactory

	// recorded reports whether the sessions of a target are recorded.
	recorded func(ctx context.Context, targetId string) (bool, error)
}

// New returns a Service. Every argument is required.
func New(r db.Reader, w db.Writer, sessions session.RepositoryFactory, targets target.RepositoryFactory, iamRepo iam.IamRepoFactory) (*Service, error) {
	if r == nil || w == nil || sessions == nil || targets == nil || iamRepo == nil {
		return nil, fmt.Errorf("observing: missing dependency")
	}
	s := &Service{reader: r, writer: w, sessions: sessions, targets: targets, iamRepo: iamRepo}
	s.recorded = s.targetRecords
	return s, nil
}

// targetRecords reads the recording settings of the target, which are what the
// worker is told when a connection of its sessions is authorized. Only the ssh
// worker copies output to observers, so no other target counts as recorded.
func (s *Service) targetRecords(ctx context.Context, targetId string) (bool, error) {
	repo, err := s.targets()
	if err != nil {
		return false, err
	}
	t, err := repo.LookupTarget(ctx, targetId)
	if err != nil || t == nil || t.GetType() != "ssh" {
		return false, err
	}
	rec, ok := t.(interface {
		GetEnableSessionRecording() bool
		GetStorageBucketId() string
	})
	return ok && rec.GetEnableSessionRecording() && rec.GetStorageBucketId() != "", nil
}

// Observer is who wants to watch, as established by their auth token.
type Observer struct {
	UserId      string
	AuthTokenId string
	// AccountId is used by grants written with account templates.
	AccountId string
}

// Grant is a token and what its holder needs to use it.
type Grant struct {
	Token       string
	Certificate []byte
	Addresses   []string
	// WebAddresses are where a web browser can watch. It is empty for a
	// moderator, who can not moderate from a browser.
	WebAddresses []string
	Expiry       time.Time
}

type servingWorker struct {
	WorkerId string
	Address  string
	// WebAddress is empty unless the worker has a listener for browsers.
	WebAddress string
}

type facts struct {
	moderated bool
	session   *session.Session
	workers   []servingWorker
}

// check says whether the user may watch the session now. A refusal wraps
// observation.ErrRefused; any other error means that it could not be decided.
func (s *Service) check(ctx context.Context, role observation.Role, sessionId, userId, accountId string) (facts, observation.Reason, error) {
	var f facts
	repo, err := s.sessions()
	if err != nil {
		return f, observation.ReasonNone, err
	}
	sess, _, err := repo.LookupSession(ctx, sessionId, session.WithIgnoreDecryptionFailures(true))
	if err != nil {
		return f, observation.ReasonNone, err
	}
	refuse := func(reason observation.Reason) (facts, observation.Reason, error) {
		return facts{}, reason, fmt.Errorf("%w: %s", observation.ErrRefused, reason)
	}
	if sess == nil || sess.UserId == "" || sess.ProjectId == "" || sess.TargetId == "" {
		return refuse(observation.ReasonNotLive)
	}
	f.session = sess

	granted, err := s.granted(ctx, role, sess, userId, accountId)
	if err != nil {
		return f, observation.ReasonNone, err
	}
	if err := s.query(ctx, `
select distinct w.public_id as worker_id, w.address as address, coalesce(o.address, '') as web_address
  from session_connection c
  join server_worker w on w.public_id = c.worker_id
  left join server_worker_observe_address o on o.worker_id = w.public_id
 where c.session_id = ?
   and c.closed_reason is null`, []any{sessionId}, func() any { return &servingWorker{} }, func(row any) {
		f.workers = append(f.workers, *row.(*servingWorker))
	}); err != nil {
		return f, observation.ReasonNone, err
	}
	// A moderated session is met on its one assigned worker, where a moderator
	// attaches before there is any connection.
	var moderation *servingWorker
	if err := s.query(ctx, `
select w.public_id as worker_id, w.address as address
  from session_moderation m
  join server_worker w on w.public_id = m.worker_id
 where m.session_id = ?`, []any{sessionId}, func() any { return &servingWorker{} }, func(row any) {
		moderation = row.(*servingWorker)
	}); err != nil {
		return f, observation.ReasonNone, err
	}
	f.moderated = moderation != nil
	waiting := moderation != nil && role == observation.Moderator
	if waiting {
		f.workers = []servingWorker{*moderation}
	}
	recorded, err := s.recorded(ctx, sess.TargetId)
	if err != nil {
		return f, observation.ReasonNone, err
	}
	live := len(f.workers) > 0 && len(sess.States) > 0 &&
		(sess.States[0].Status == session.StatusActive ||
			(waiting && sess.States[0].Status == session.StatusPending)) &&
		sess.ExpirationTime.GetTimestamp().AsTime().After(time.Now())

	reason, err := observation.Allow(observation.Request{
		Role:          role,
		UserId:        userId,
		SessionUserId: sess.UserId,
		Granted:       granted,
		Live:          live,
		Recorded:      recorded,
		// Workers copy the output of recorded sessions only, after it was
		// masked, so an observer gets what the user gets.
		MaskingHonored: recorded,
	})
	return f, reason, err
}

func (s *Service) granted(ctx context.Context, role observation.Role, sess *session.Session, userId, accountId string) (bool, error) {
	var a action.Type
	switch role {
	case observation.Observer:
		a = action.Observe
	case observation.Moderator:
		a = action.Moderate
	default:
		return false, nil
	}
	repo, err := s.iamRepo()
	if err != nil {
		return false, err
	}
	scope, err := repo.LookupScope(ctx, sess.ProjectId)
	if err != nil || scope == nil {
		return false, err
	}
	tuples, err := repo.GrantsForUser(ctx, userId, []resource.Type{resource.Session}, sess.ProjectId)
	if err != nil {
		return false, err
	}
	grants := make([]perms.Grant, 0, len(tuples))
	for _, tuple := range tuples {
		opts := []perms.Option{perms.WithUserId(userId), perms.WithSkipFinalValidation(true)}
		if accountId != "" {
			opts = append(opts, perms.WithAccountId(accountId))
		}
		g, err := perms.Parse(ctx, tuple, opts...)
		if err != nil {
			return false, err
		}
		grants = append(grants, g)
	}
	res := perms.Resource{
		ScopeId:       sess.ProjectId,
		ParentScopeId: scope.GetParentId(),
		Id:            sess.PublicId,
		Type:          resource.Session,
	}
	return perms.NewACL(grants...).Allowed(res, a, userId).Authorized, nil
}

func (s *Service) query(ctx context.Context, q string, args []any, newRow func() any, add func(any)) error {
	rows, err := s.reader.Query(ctx, q, args)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		row := newRow()
		if err := s.reader.ScanRows(ctx, rows, row); err != nil {
			return err
		}
		add(row)
	}
	return rows.Err()
}

// hashToken returns the hex of the hash of a token, for decode(?, 'hex'): a
// byte slice given to a query is spread over several parameters.
func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// MayTerminate says whether the user may end the session as its moderator: the
// same conditions as for moderating it, so never their own session.
func (s *Service) MayTerminate(ctx context.Context, sessionId string, o Observer) (observation.Reason, error) {
	_, reason, err := s.check(ctx, observation.Moderator, sessionId, o.UserId, o.AccountId)
	return reason, err
}

// Issue returns a token for one user to watch one session, as an observer or as
// a moderator.
func (s *Service) Issue(ctx context.Context, role observation.Role, sessionId string, o Observer) (*Grant, observation.Reason, error) {
	if sessionId == "" || o.UserId == "" || o.AuthTokenId == "" {
		return nil, observation.ReasonInvalidRequest, fmt.Errorf("%w: %s", observation.ErrRefused, observation.ReasonInvalidRequest)
	}
	f, reason, err := s.check(ctx, role, sessionId, o.UserId, o.AccountId)
	if err != nil {
		return nil, reason, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, observation.ReasonNone, err
	}
	g := &Grant{
		Token:       base64.RawURLEncoding.EncodeToString(raw),
		Certificate: f.session.Certificate,
		Expiry:      f.session.ExpirationTime.GetTimestamp().AsTime(),
	}
	if limit := time.Now().Add(maxLifetime); g.Expiry.After(limit) {
		g.Expiry = limit
	}
	for _, w := range f.workers {
		g.Addresses = append(g.Addresses, w.Address)
		if role == observation.Observer && w.WebAddress != "" {
			g.WebAddresses = append(g.WebAddresses, w.WebAddress)
		}
	}
	if _, err := s.writer.Exec(ctx, `delete from session_observation_token where expiration_time < now()`, nil); err != nil {
		return nil, observation.ReasonNone, err
	}
	if _, err := s.writer.Exec(ctx, `
insert into session_observation_token
  (token_hash, session_id, user_id, auth_token_id, role, expiration_time)
values
  (decode(?, 'hex'), ?, ?, ?, ?, ?)`, []any{hashToken(g.Token), sessionId, o.UserId, o.AuthTokenId, string(role), g.Expiry}); err != nil {
		return nil, observation.ReasonNone, err
	}
	return g, observation.ReasonNone, nil
}

// Confirmation is what a worker is told about an observer.
type Confirmation struct {
	// ModerationRequired is set when the session needs an attached moderator.
	ModerationRequired bool
	SessionId          string
	UserId             string
	Role               observation.Role
	Expiry             time.Time
}

type tokenRow struct {
	SessionId      string
	UserId         string
	AuthAccountId  string
	Role           string
	ExpirationTime time.Time
}

// Confirm says whether the token a worker was shown still allows watching. The
// worker must be serving the session. attached says that the holder of the
// token is watching now, which for a moderator of a moderated session lets
// connections be made for a while.
func (s *Service) Confirm(ctx context.Context, token, workerId string, attached bool) (*Confirmation, error) {
	refused := func(reason observation.Reason) (*Confirmation, error) {
		return nil, fmt.Errorf("%w: %s", observation.ErrRefused, reason)
	}
	if token == "" || workerId == "" {
		return refused(observation.ReasonInvalidRequest)
	}
	// The token works only while it has not expired, was first used in time,
	// and the auth token it was asked with still exists and has not expired.
	var row *tokenRow
	if err := s.query(ctx, `
update session_observation_token t
   set first_used_time = coalesce(t.first_used_time, now())
  from auth_token a
 where t.token_hash = decode(?, 'hex')
   and t.expiration_time > now()
   and (t.first_used_time is not null or t.create_time > ?)
   and a.public_id = t.auth_token_id
   and a.expiration_time > now()
   and not exists (select 1 from iam_user_deactivation d where d.user_id = t.user_id)
returning t.session_id, t.user_id, a.auth_account_id, t.role, t.expiration_time`,
		[]any{hashToken(token), time.Now().Add(-firstUseWithin)},
		func() any { return &tokenRow{} }, func(r any) { row = r.(*tokenRow) },
	); err != nil {
		return nil, err
	}
	if row == nil {
		return refused(observation.ReasonNotGranted)
	}
	f, _, err := s.check(ctx, observation.Role(row.Role), row.SessionId, row.UserId, row.AuthAccountId)
	if err != nil {
		return nil, err
	}
	serving := false
	for _, w := range f.workers {
		serving = serving || w.WorkerId == workerId
	}
	if !serving {
		return refused(observation.ReasonNotLive)
	}
	if attached && observation.Role(row.Role) == observation.Moderator {
		if _, err := s.writer.Exec(ctx, `
update session_moderation set moderator_until = now() + make_interval(secs => ?)
 where session_id = ? and worker_id = ?`, []any{moderatorLasts.Seconds(), row.SessionId, workerId}); err != nil {
			return nil, err
		}
	}
	c := &Confirmation{SessionId: row.SessionId, UserId: row.UserId, Role: observation.Role(row.Role), Expiry: time.Now().Add(confirmationLasts), ModerationRequired: f.moderated}
	if c.Expiry.After(row.ExpirationTime) {
		c.Expiry = row.ExpirationTime
	}
	return c, nil
}
