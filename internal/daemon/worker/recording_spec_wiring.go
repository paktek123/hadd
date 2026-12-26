// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	bsrssh "github.com/paktek123/hadd/internal/bsr/ssh"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/session"
)

// defaultSSHSessionCapacity is the number of scratch bytes reserved for one
// recorded ssh session, out of defaultSSHScratchQuota.
const defaultSSHSessionCapacity int64 = 256 << 20

// managedSessionSource is the AuthorisedSessionSource over the worker's session
// manager. The manager is created after the recording factory is installed, so
// it is read on each call. Only what the controller sent in LookupSession is
// used.
type managedSessionSource struct {
	manager  func() session.Manager
	workerId func() string
}

var _ AuthorisedSessionSource = (*managedSessionSource)(nil)

// SessionMeta returns ErrRecordingSpec until the manager exists, and for any
// session or worker it cannot identify completely.
//
// The controller does not yet send credential metadata, so bsr.NewSession
// refuses to open a recording from this value: recording stays refused.
func (s *managedSessionSource) SessionMeta(_ context.Context, sessionId string) (*bsr.SessionMeta, error) {
	if s == nil || s.manager == nil || s.workerId == nil || sessionId == "" {
		return nil, ErrRecordingSpec
	}
	m := s.manager()
	if isNilIface(m) {
		return nil, ErrRecordingSpec
	}
	sess := m.Get(sessionId)
	if isNilIface(sess) || sess.GetId() != sessionId {
		return nil, ErrRecordingSpec
	}
	t, ok := sess.(interface{ GetTargetId() string })
	if !ok {
		return nil, ErrRecordingSpec
	}
	workerId, userId, targetId := s.workerId(), sess.GetUserId(), t.GetTargetId()
	if workerId == "" || userId == "" || targetId == "" {
		return nil, ErrRecordingSpec
	}
	return &bsr.SessionMeta{
		PublicId: sessionId,
		Endpoint: sess.GetEndpoint(),
		User:     &bsr.User{PublicId: userId},
		Target:   &bsr.Target{PublicId: targetId, EnableSessionRecording: true},
		Worker:   &bsr.Worker{PublicId: workerId},
	}, nil
}

// sshRecordingSignals reports a recording failure as a system event. The
// recording connection closes the upstream itself before it calls Terminate.
// The reason text is not forwarded.
type sshRecordingSignals struct{ write sysEventWriter }

// Terminate implements recguard.Terminator.
func (s sshRecordingSignals) Terminate(ctx context.Context, _ string) error {
	if s.write != nil {
		s.write(ctx, "worker.sshRecording", "ssh session terminated: recording failed", "protocol", string(bsrssh.Protocol))
	}
	return nil
}

// MarkIncomplete implements recguard.Marker.
func (s sshRecordingSignals) MarkIncomplete(ctx context.Context, _ string) error {
	if s.write != nil {
		s.write(ctx, "worker.sshRecording", "ssh session recording is incomplete", "protocol", string(bsrssh.Protocol))
	}
	return nil
}

// sshSpecProviderFor builds the production SpecProvider. It returns a nil
// interface when the bsr KMS wrapper or the session source is missing, so
// installSSHRecording keeps recording refused.
func sshSpecProviderFor(wrapper wrapping.Wrapper, source AuthorisedSessionSource, write sysEventWriter) sshproxy.SpecProvider {
	if isNilIface(wrapper) || isNilIface(source) {
		return nil
	}
	signals := sshRecordingSignals{write: write}
	p, err := newRecordingSpecProvider(wrapper, source, defaultSSHSessionCapacity, signals, signals)
	if err != nil {
		return nil
	}
	return p
}
