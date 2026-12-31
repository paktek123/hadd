// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targethttp "github.com/paktek123/hadd/internal/target/http"
	targetmongodb "github.com/paktek123/hadd/internal/target/mongodb"
	targetmssql "github.com/paktek123/hadd/internal/target/mssql"
	targetmysql "github.com/paktek123/hadd/internal/target/mysql"
	targetpostgres "github.com/paktek123/hadd/internal/target/postgres"
	"github.com/paktek123/hadd/internal/target/rdp"
	targetredis "github.com/paktek123/hadd/internal/target/redis"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/paktek123/hadd/internal/target/tcp"
)

var errSshSessionTarget = errors.New("handlers: ssh session target could not be read")

// SetTargetRepo lets AuthorizeConnection read the stored ssh target of a
// session. It is called once, before the service is registered.
func (ws *workerServiceServer) SetTargetRepo(fn target.RepositoryFactory) {
	ws.targetRepoFn = fn
}

// protocolContextFor returns the protocol context hook for a session. Ssh
// sessions use the stored ssh target, so injection and recording targets get
// the host key policy or are refused. An ssh session is also refused when no
// target repository is installed, and so is a missing session. Every other
// session keeps getProtocolContext.
func (ws *workerServiceServer) protocolContextFor(sess *session.Session) SshProtocolContextFunc {
	// A nil lookup always refuses.
	if sess == nil {
		return NewSshProtocolContext(nil)
	}
	switch target.SubtypeFromId(sess.TargetId) {
	case ssh.Subtype:
	case targethttp.Subtype:
		return newHttpProtocolContext(sess, ws.httpContextFor(sess))
	case targetpostgres.Subtype, targetmysql.Subtype, targetmongodb.Subtype, targetredis.Subtype, targetmssql.Subtype:
		return newDatabaseProtocolContext(sess, ws.databaseContextFor(sess))
	case rdp.Subtype:
		return newRdpProtocolContext(sess, ws.rdpContextFor(sess), plainRelayFallback(getProtocolContext))
	case tcp.Subtype:
		return plainRelayFallback(getProtocolContext)
	default:
		return getProtocolContext
	}
	if ws.targetRepoFn == nil {
		return NewSshProtocolContext(nil)
	}
	lookup := func(ctx context.Context, id string) (target.Target, error) {
		repo, err := ws.targetRepoFn()
		if err != nil || repo == nil {
			return nil, errSshSessionTarget
		}
		return repo.LookupTarget(ctx, id)
	}
	return ws.withRunbookRun(sess, sshSessionProtocolContext(sess, lookup, ws.sshInjectionFor(sess)))
}

// sshSessionProtocolContext builds the hook for one ssh session from a stored
// target lookup.
func sshSessionProtocolContext(sess *session.Session, lookup func(context.Context, string) (target.Target, error), injection ...sshInjection) SshProtocolContextFunc {
	return NewSshProtocolContext(NewSshTargetLookup(sshSessionTargetSource(sess, lookup)), injection...)
}

// sshSessionTargetSource builds an SshTargetSource for one session. The target
// id, upstream address and expiration come from the stored session; the
// session id in the call must match it.
func sshSessionTargetSource(sess *session.Session, lookup func(context.Context, string) (target.Target, error)) SshTargetSource {
	return func(ctx context.Context, sessionId string) (target.Target, []target.CredentialSource, string, time.Time, error) {
		fail := func() (target.Target, []target.CredentialSource, string, time.Time, error) {
			return nil, nil, "", time.Time{}, errSshSessionTarget
		}
		if sess == nil || lookup == nil || sessionId == "" || sessionId != sess.PublicId || sess.TargetId == "" {
			return fail()
		}
		u, err := url.Parse(sess.Endpoint)
		if err != nil || u.Host == "" {
			return fail()
		}
		t, err := lookup(ctx, sess.TargetId)
		if err != nil || t == nil {
			return fail()
		}
		// The host key policy is the one stored with the session when it was
		// authorized, so a later edit of the target does not change it.
		if st, ok := t.(*ssh.Target); ok && st != nil {
			st.SetStoredHostKeyPolicy(sess.SshHostKeyPolicyKeys, sess.SshHostKeyPolicyCas)
		}
		var exp time.Time
		if ts := sess.ExpirationTime.GetTimestamp(); ts != nil {
			exp = ts.AsTime()
		}
		return t, t.GetCredentialSources(), u.Host, exp, nil
	}
}
