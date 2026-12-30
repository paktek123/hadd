// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	bsrssh "github.com/paktek123/hadd/internal/bsr/ssh"
	"github.com/paktek123/hadd/internal/credential"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/session"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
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
	// credentials reads the injected credentials of a session from the
	// controller.
	credentials func(ctx context.Context, sessionId string) ([]*pbs.RecordingCredential, error)
}

var _ AuthorisedSessionSource = (*managedSessionSource)(nil)

// SessionMeta returns ErrRecordingSpec until the manager exists, and for any
// session or worker it cannot identify completely.
//
// A recording names the injected credentials, which the controller sends only
// to the worker that may record the session. Without one that can be named,
// bsr.NewSession refuses to open the recording.
func (s *managedSessionSource) SessionMeta(ctx context.Context, sessionId string) (*bsr.SessionMeta, error) {
	if s == nil || s.manager == nil || s.workerId == nil || s.credentials == nil || sessionId == "" {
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
	creds, err := s.credentials(ctx, sessionId)
	if err != nil {
		return nil, ErrRecordingSpec
	}
	sm := &bsr.SessionMeta{
		PublicId: sessionId,
		Endpoint: sess.GetEndpoint(),
		User:     &bsr.User{PublicId: userId},
		Target:   &bsr.Target{PublicId: targetId, EnableSessionRecording: true},
		Worker:   &bsr.Worker{PublicId: workerId},
	}
	for _, c := range creds {
		addRecordingCredential(sm, c)
	}
	return sm, nil
}

// addRecordingCredential names c in sm. A kind this worker does not know is
// left out.
func addRecordingCredential(sm *bsr.SessionMeta, c *pbs.RecordingCredential) {
	id, username := c.GetPublicId(), c.GetUsername()
	if id == "" {
		return
	}
	purposes := []string{string(credential.InjectedApplicationPurpose)}
	static := bsr.StaticCredentialStore{PublicId: c.GetCredentialStoreId(), ProjectId: c.GetProjectId()}
	vault := bsr.VaultCredentialStore{PublicId: c.GetCredentialStoreId(), ProjectId: c.GetProjectId()}
	switch c.GetKind() {
	case pbs.RecordingCredential_KIND_STATIC_USERNAME_PASSWORD:
		sm.StaticUsernamePasswordCredentials = append(sm.StaticUsernamePasswordCredentials,
			bsr.StaticUsernamePasswordCredential{PublicId: id, Username: username, Purposes: purposes, CredentialStore: static})
	case pbs.RecordingCredential_KIND_STATIC_SSH_PRIVATE_KEY:
		sm.StaticSshPrivateKeyCredentials = append(sm.StaticSshPrivateKeyCredentials,
			bsr.StaticSshPrivateKeyCredential{PublicId: id, Username: username, Purposes: purposes, CredentialStore: static})
	case pbs.RecordingCredential_KIND_STATIC_JSON:
		sm.StaticJSONCredentials = append(sm.StaticJSONCredentials,
			bsr.StaticJsonCredential{PublicId: id, Purposes: purposes, CredentialStore: static})
	case pbs.RecordingCredential_KIND_VAULT_LIBRARY:
		sm.VaultGenericLibraries = append(sm.VaultGenericLibraries,
			bsr.VaultGenericLibrary{PublicId: id, Purposes: purposes, CredentialStore: vault})
	case pbs.RecordingCredential_KIND_VAULT_SSH_CERTIFICATE_LIBRARY:
		sm.VaultSshCertificateLibraries = append(sm.VaultSshCertificateLibraries,
			bsr.VaultSshCertificateLibrary{PublicId: id, Username: username, Purposes: purposes, CredentialStore: vault})
	}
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
