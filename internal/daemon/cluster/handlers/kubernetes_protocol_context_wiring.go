// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"net/url"

	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/kubernetes"
)

var errKubernetesSessionTarget = errors.New("handlers: kubernetes session target could not be read")

// SetKubernetesTargetRepo lets AuthorizeConnection read the stored kubernetes
// target of a session. It is called once, before the service is registered.
func (ws *workerServiceServer) SetKubernetesTargetRepo(fn target.RepositoryFactory) {
	ws.kubernetesTargetRepoFn = fn
}

// kubernetesContextFor returns the kubernetes protocol context hook for a
// session, or nil when the session is not for a kubernetes target. A
// kubernetes session with no target repository installed, and a missing
// session, get a hook that always refuses.
func (ws *workerServiceServer) kubernetesContextFor(sess *session.Session) KubernetesProtocolContextFunc {
	// A nil lookup always refuses.
	if sess == nil {
		return NewKubernetesProtocolContext(nil)
	}
	if target.SubtypeFromId(sess.TargetId) != kubernetes.Subtype {
		return nil
	}
	if ws.kubernetesTargetRepoFn == nil {
		return NewKubernetesProtocolContext(nil)
	}
	return NewKubernetesProtocolContext(&kubernetesSessionLookup{
		sess: sess,
		lookup: func(ctx context.Context, id string) (target.Target, error) {
			repo, err := ws.kubernetesTargetRepoFn()
			if err != nil || repo == nil {
				return nil, errKubernetesSessionTarget
			}
			return repo.LookupTarget(ctx, id)
		},
	})
}

// kubernetesSessionLookup reads the stored target of one session. The target
// id and upstream address come from the stored session.
type kubernetesSessionLookup struct {
	sess   *session.Session
	lookup func(context.Context, string) (target.Target, error)
}

// LookupKubernetesTarget implements KubernetesTargetLookup. It is only used
// for sessions of kubernetes targets, so anything unreadable is an error and
// never "not a kubernetes session".
func (l *kubernetesSessionLookup) LookupKubernetesTarget(ctx context.Context, sessionId string) (KubernetesTargetInfo, bool, error) {
	fail := func() (KubernetesTargetInfo, bool, error) {
		return KubernetesTargetInfo{}, false, errKubernetesSessionTarget
	}
	if l == nil || l.sess == nil || l.lookup == nil || sessionId == "" || sessionId != l.sess.PublicId || l.sess.TargetId == "" {
		return fail()
	}
	u, err := url.Parse(l.sess.Endpoint)
	if err != nil || u.Scheme != kubernetes.Subtype.String() || u.User != nil || u.Host == "" {
		return fail()
	}
	t, err := l.lookup(ctx, l.sess.TargetId)
	if err != nil {
		return fail()
	}
	kt, ok := t.(*kubernetes.Target)
	if !ok || kt == nil {
		return fail()
	}
	return KubernetesTargetInfo{Target: kt, UpstreamAddress: u.Host}, true, nil
}
