// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/bsr/ssh/recorder"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/recguard"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
	berrors "github.com/paktek123/hadd/internal/errors"
)

// finalizeTimeout bounds finalisation (finish, upload, discard) of one
// recording when its session closes.
const finalizeTimeout = 5 * time.Minute

// RecordingScratch is the local recording store used by the factory. It is
// satisfied by *scratch.Store.
type RecordingScratch interface {
	ScratchReserver
	bsrfs.Store
}

// RecordingFinalizer finishes a recording and submits it for upload. It is
// satisfied by *finalize.Finalizer. A failed finalisation must keep the
// scratch data.
type RecordingFinalizer interface {
	Finalize(ctx context.Context, sessionID string) (upload.Result, error)
}

// FinalizeReporter is told the outcome of every finalisation, so a failure to
// finalise is never silent. It must not block (not enforced; it is called
// inline from Close).
type FinalizeReporter interface {
	RecordingFinalized(ctx context.Context, sessionID string, res upload.Result, err error)
}

// SessionRecordingSpec carries the per-session inputs of a recording. They
// come from the authorised session (never from the client).
type SessionRecordingSpec struct {
	Meta        *bsr.SessionRecordingMeta
	SessionMeta *bsr.SessionMeta
	Keys        *kms.Keys
	// ConnectionId identifies the recorded connection in the BSR.
	ConnectionId string
	// Capacity is the number of scratch bytes reserved for the session.
	Capacity int64
	// Terminator and Marker are used when a recording write fails; see
	// RecordingDeps.
	Terminator recguard.Terminator
	Marker     recguard.Marker
}

// SpecProvider resolves the recording inputs for an authorised session.
type SpecProvider interface {
	RecordingSpec(ctx context.Context, auth Authorization) (SessionRecordingSpec, error)
}

// BucketChecker proves that the session's storage bucket takes writes. Its
// error must not carry bucket or credential data.
type BucketChecker interface {
	CheckBucket(ctx context.Context, sessionId string) error
}

// RecordingRegistrar has the controller create the session's recording record,
// so a recording that is never uploaded shows as incomplete.
type RecordingRegistrar interface {
	RegisterRecording(ctx context.Context, sessionId string) error
}

// registerTimeout bounds RegisterRecording at session start.
const registerTimeout = 15 * time.Second

// bucketCheckTimeout bounds CheckBucket at session start.
const bucketCheckTimeout = 15 * time.Second

// RecordingFactoryDeps are the dependencies of NewRecordingFactory. All
// fields are required.
type RecordingFactoryDeps struct {
	Scratch   RecordingScratch
	Finalizer RecordingFinalizer
	Specs     SpecProvider
	Reporter  FinalizeReporter
	Bucket    BucketChecker
	Registrar RecordingRegistrar
}

type recordingFactory struct {
	deps RecordingFactoryDeps
	// recorded holds the ids of sessions that already have a recording. A
	// recording is stored under its session id and the finalizer remembers a
	// finished upload, so a second one would never be uploaded or would
	// replace the first. The set is in memory only, as the finalizer's cache is:
	// a worker restart forgets it, so do not rely on it across restarts. It
	// holds one id per recorded session for the life of the process and is
	// never pruned.
	recorded sync.Map
}

var _ RecordingFactory = (*recordingFactory)(nil)

// NewRecordingFactory returns the RecordingFactory that records each session
// as a BSR into the local scratch store and finalises it when the session's
// upstream connection closes. It fails closed: a missing dependency is a
// constructor error, and any scratch, spec or recorder error while wrapping
// refuses the session. It is not wired into the worker yet.
func NewRecordingFactory(deps RecordingFactoryDeps) (RecordingFactory, error) {
	const op = "ssh.NewRecordingFactory"
	ctx := context.Background()
	switch {
	case deps.Scratch == nil:
		return nil, errNew(ctx, op, "missing scratch store")
	case deps.Finalizer == nil:
		return nil, errNew(ctx, op, "missing finalizer")
	case deps.Specs == nil:
		return nil, errNew(ctx, op, "missing spec provider")
	case deps.Reporter == nil:
		return nil, errNew(ctx, op, "missing reporter")
	case deps.Bucket == nil:
		return nil, errNew(ctx, op, "missing bucket checker")
	case deps.Registrar == nil:
		return nil, errNew(ctx, op, "missing recording registrar")
	}
	return &recordingFactory{deps: deps}, nil
}

// storageChecker is implemented by a factory that can check a session's
// storage before the worker connects to the target.
type storageChecker interface {
	checkStorage(ctx context.Context, sessionId string) error
}

// checkStorage refuses a session whose recording could not be stored.
func (f *recordingFactory) checkStorage(ctx context.Context, sessionId string) error {
	cctx, cancel := context.WithTimeout(ctx, bucketCheckTimeout)
	defer cancel()
	if err := f.deps.Bucket.CheckBucket(cctx, sessionId); err != nil || cctx.Err() != nil {
		return errNew(ctx, "ssh.recordingFactory.checkStorage", "recording storage bucket is unavailable")
	}
	return nil
}

// Wrap checks that the storage bucket takes writes, reserves scratch space,
// builds the BSR recorder over it and returns
// the recording upstream. A reservation failure (for example quota exceeded)
// returns an error before anything is dialled. A recorded session supports one
// recorded connection on a worker: a later one is refused.
func (f *recordingFactory) Wrap(ctx context.Context, auth Authorization, inner Upstream) (Upstream, error) {
	const op = "ssh.recordingFactory.Wrap"
	if inner == nil {
		return nil, errNew(ctx, op, "missing inner upstream")
	}
	spec, err := f.deps.Specs.RecordingSpec(ctx, auth)
	if err != nil {
		return nil, berrors.Wrap(ctx, err, berrors.Op(op), berrors.WithMsg("resolving recording spec"))
	}
	if spec.Meta == nil || spec.SessionMeta == nil || spec.Keys == nil || spec.ConnectionId == "" {
		return nil, errNew(ctx, op, "incomplete recording spec")
	}
	sid := auth.SessionId
	// Checked again here, before anything is reserved, for a caller that did
	// not check before opening the target connection.
	if err := f.checkStorage(ctx, sid); err != nil {
		return nil, err
	}
	if err := f.deps.Scratch.Reserve(sid, spec.Capacity); err != nil {
		return nil, berrors.Wrap(ctx, err, berrors.Op(op), berrors.WithMsg("reserving recording capacity"))
	}
	// Checked after Reserve: a recording is marked before its scratch data can
	// be removed, so a reservation that succeeds afterwards sees the mark.
	if _, ok := f.recorded.Load(sid); ok {
		_ = f.deps.Scratch.Discard(sid)
		return nil, errNew(ctx, op, "session already has a recording")
	}
	// Nothing has been recorded yet, so the reservation can be dropped if
	// setup fails.
	fail := func(err error, msg string) (Upstream, error) {
		_ = f.deps.Scratch.Discard(sid)
		return nil, berrors.Wrap(ctx, err, berrors.Op(op), berrors.WithMsg(msg))
	}
	fs, err := bsrfs.New(f.deps.Scratch, sid)
	if err != nil {
		return fail(err, "creating recording storage")
	}
	sess, err := bsr.NewSession(ctx, spec.Meta, spec.SessionMeta, fs, spec.Keys, bsr.WithSupportsMultiplex(true))
	if err != nil {
		return fail(err, "creating BSR session")
	}
	rec, err := recorder.NewRecorder(ctx, sess, spec.ConnectionId)
	if err != nil {
		return fail(err, "creating BSR recorder")
	}
	ru, err := NewRecordingUpstream(ctx, inner, RecordingDeps{
		SessionId: sid,
		Capacity:  spec.Capacity,
		// The capacity was reserved above, before the BSR meta files were
		// written, so the dial must not reserve it again.
		Scratch:    &reservedScratch{ScratchReserver: f.deps.Scratch},
		Recorder:   rec,
		Terminator: spec.Terminator,
		Marker:     spec.Marker,
	})
	if err != nil {
		return fail(err, "creating recording upstream")
	}
	// Last, so that a session refused above leaves no record. Without the
	// record the session is refused before the target is dialled.
	rctx, cancel := context.WithTimeout(ctx, registerTimeout)
	defer cancel()
	if err := f.deps.Registrar.RegisterRecording(rctx, sid); err != nil {
		return fail(err, "registering the recording")
	}
	return &finalizingUpstream{inner: ru, f: f, sessionId: sid, bsr: sess, start: time.Now(), ctx: context.WithoutCancel(ctx)}, nil
}

// reservedScratch makes the first Reserve a no-op because the factory has
// already reserved the session's capacity.
type reservedScratch struct {
	ScratchReserver
	once sync.Once
}

func (r *reservedScratch) Reserve(sessionID string, capacity int64) error {
	skipped := false
	r.once.Do(func() { skipped = true })
	if skipped {
		return nil
	}
	return r.ScratchReserver.Reserve(sessionID, capacity)
}

// finalizingUpstream finalises the recording when the connection it dials is
// closed. A wrapped upstream supports a single Dial, like RecordingUpstream;
// finalisation runs at most once per upstream. If Wrap succeeds but Dial is
// never called, the caller must call abandon to release the reservation.
// Finalisation runs
// inline when the connection is closed (bounded by finalizeTimeout); callers
// that cannot afford that should close the connection from a goroutine.
type finalizingUpstream struct {
	inner     *RecordingUpstream
	f         *recordingFactory
	sessionId string
	bsr       *bsr.Session
	start     time.Time
	ctx       context.Context

	once   sync.Once
	err    error
	dialed atomic.Bool
}

// abandon drops the scratch reservation of a session that was never dialled
// (for example a failed client handshake), so it does not use up the quota.
// Once Dial has been called it does nothing.
func (u *finalizingUpstream) abandon() {
	if u.dialed.CompareAndSwap(false, true) {
		_ = u.f.deps.Scratch.Discard(u.sessionId)
	}
}

func (u *finalizingUpstream) Dial(ctx context.Context) (UpstreamConn, error) {
	if !u.dialed.CompareAndSwap(false, true) {
		return nil, errNew(ctx, "ssh.finalizingUpstream.Dial", "upstream already used")
	}
	conn, err := u.inner.Dial(ctx)
	if err != nil {
		return nil, err
	}
	return &finalizingConn{UpstreamConn: conn, u: u}, nil
}

type finalizingConn struct {
	UpstreamConn
	u *finalizingUpstream
}

// closeSession writes the BSR session summary and closes the session
// container.
func (u *finalizingUpstream) closeSession(ctx context.Context) error {
	return errors.Join(
		u.bsr.EncodeSummary(ctx, &bsr.BaseSessionSummary{Id: u.sessionId, ConnectionCount: 1, StartTime: u.start, EndTime: time.Now()}),
		u.bsr.Close(ctx),
	)
}

// Close closes the recording connection and then finalises the recording
// exactly once. Finalisation failures keep the scratch data (for orphan
// recovery), are reported, and are returned; nothing is discarded here.
func (c *finalizingConn) Close() error {
	closeErr := c.UpstreamConn.Close()
	c.u.once.Do(func() {
		c.u.f.recorded.Store(c.u.sessionId, struct{}{})
		ctx, cancel := context.WithTimeout(c.u.ctx, finalizeTimeout)
		defer cancel()
		// The session summary and checksums must be written first, or the
		// recording fails validation. A failure is reported with the result;
		// finalisation still runs, and validates what is on disk.
		serr := c.u.closeSession(ctx)
		res, ferr := c.u.f.deps.Finalizer.Finalize(ctx, c.u.sessionId)
		ferr = errors.Join(serr, ferr)
		c.u.f.deps.Reporter.RecordingFinalized(ctx, c.u.sessionId, res, ferr)
		if ferr != nil {
			ferr = fmt.Errorf("ssh.recordingFactory: finalising recording: %w", ferr)
		}
		c.u.err = ferr
	})
	return errors.Join(closeErr, c.u.err)
}
