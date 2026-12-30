// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"sync"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bsrrdp "github.com/paktek123/hadd/internal/bsr/rdp"
	"github.com/paktek123/hadd/internal/bsr/rdp/recorder"
	rdphandler "github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/handler"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
)

const (
	// defaultRdpSessionCapacity is the number of scratch bytes reserved for one
	// recorded rdp session. A longer recording takes from the unreserved part
	// of the quota, and ends when there is none.
	defaultRdpSessionCapacity int64 = 256 << 20

	rdpRecordingCheckTimeout    = 15 * time.Second
	rdpRecordingFinalizeTimeout = 5 * time.Minute
)

// errRdpRecording is the one error of a recording that can not be started. It
// carries no detail, which could hold paths, bucket data or key material.
var errRdpRecording = errors.New("worker: rdp session cannot be recorded")

// rdpScratch is the local store of rdp recordings. It is satisfied by
// *scratch.Store.
type rdpScratch interface {
	sshproxy.RecordingScratch
	MarkIncomplete(sessionId string) error
}

// rdpRecordingDeps are what recording an rdp session needs. All are required.
type rdpRecordingDeps struct {
	Scratch   rdpScratch
	Finalizer sshproxy.RecordingFinalizer
	Bucket    sshproxy.BucketChecker
	Registrar sshproxy.RecordingRegistrar
	Reporter  sshproxy.FinalizeReporter
	Wrapper   wrapping.Wrapper
	Sessions  AuthorisedSessionSource
	// Events may be nil.
	Events sysEventWriter
}

// installRdpRecording installs the rdp recorder when every dependency is
// present, and otherwise uninstalls it, so that sessions that must be recorded
// are refused. It returns whether it was installed.
func installRdpRecording(ctx context.Context, d rdpRecordingDeps, write sysEventWriter) bool {
	var missing []string
	for _, dep := range []struct {
		name  string
		value any
	}{
		{"recording_storage_path", d.Scratch},
		{"finalizer", d.Finalizer},
		{"bucket_check", d.Bucket},
		{"registrar", d.Registrar},
		{"reporter", d.Reporter},
		{"bsr_kms_wrapper", d.Wrapper},
		{"session_source", d.Sessions},
	} {
		if isNilIface(dep.value) {
			missing = append(missing, dep.name)
		}
	}
	if len(missing) > 0 {
		rdphandler.InstallRecorder(nil)
		if write != nil {
			write(ctx, "worker.installRdpRecording",
				"rdp session recording not available: sessions that require recording will be refused",
				"missing", missing)
		}
		return false
	}
	d.Events = write
	rdphandler.InstallRecorder(&rdpRecorder{deps: d})
	return true
}

// rdpRecorder records rdp sessions into the scratch store. A session has one
// recording, of one connection.
type rdpRecorder struct {
	deps rdpRecordingDeps
	// recorded holds the ids of sessions whose recording was finished. As for
	// ssh, it is in memory only.
	recorded sync.Map
}

var _ rdphandler.Recorder = (*rdpRecorder)(nil)

// Start creates the recording of a session: its keys, the recording files and
// the controller's record. Any failure refuses the session.
func (r *rdpRecorder) Start(ctx context.Context, sessionId, connectionId string) (rdphandler.Recording, error) {
	if sessionId == "" || connectionId == "" {
		return nil, errRdpRecording
	}
	meta, err := r.deps.Sessions.SessionMeta(ctx, sessionId)
	if err != nil || meta == nil || meta.PublicId != sessionId {
		return nil, errRdpRecording
	}
	keys, err := kms.CreateKeys(ctx, r.deps.Wrapper, sessionId)
	if err != nil || keys == nil {
		return nil, errRdpRecording
	}
	checkCtx, cancel := context.WithTimeout(ctx, rdpRecordingCheckTimeout)
	defer cancel()
	if r.deps.Bucket.CheckBucket(checkCtx, sessionId) != nil || checkCtx.Err() != nil {
		return nil, errRdpRecording
	}
	// Fails when another connection of the session is being recorded.
	if r.deps.Scratch.Reserve(sessionId, defaultRdpSessionCapacity) != nil {
		return nil, errRdpRecording
	}
	// Checked after Reserve: a recording is marked before its scratch data can
	// be removed.
	if _, ok := r.recorded.Load(sessionId); ok {
		_ = r.deps.Scratch.Discard(sessionId)
		return nil, errRdpRecording
	}
	out := &rdpRecording{r: r, sessionId: sessionId, start: time.Now(), ctx: context.WithoutCancel(ctx)}
	fail := func() (rdphandler.Recording, error) {
		out.Abandon()
		return nil, errRdpRecording
	}
	fs, err := bsrfs.New(r.deps.Scratch, sessionId)
	if err != nil {
		return fail()
	}
	out.session, err = bsr.NewSession(out.ctx, &bsr.SessionRecordingMeta{Id: sessionId, Protocol: bsrrdp.Protocol}, meta, fs, keys)
	if err != nil {
		return fail()
	}
	out.connection, err = recorder.NewRecorder(out.ctx, out.session, keys, connectionId)
	if err != nil {
		return fail()
	}
	// Last, so that a session refused above leaves no record.
	registerCtx, done := context.WithTimeout(ctx, rdpRecordingCheckTimeout)
	defer done()
	if r.deps.Registrar.RegisterRecording(registerCtx, sessionId) != nil {
		return fail()
	}
	return out, nil
}

type rdpRecording struct {
	r          *rdpRecorder
	sessionId  string
	session    *bsr.Session
	connection *recorder.Recorder
	start      time.Time
	ctx        context.Context

	once   sync.Once
	err    error
	failed sync.Once
}

// Capture implements rdphandler.Recording. A packet that can not be written
// marks the recording incomplete.
func (c *rdpRecording) Capture(fromClient bool, packet []byte) error {
	err := c.connection.Capture(fromClient, packet)
	if err != nil {
		c.failed.Do(c.markIncomplete)
	}
	return err
}

// markIncomplete keeps a recording that lacks a packet from being uploaded as
// a whole one.
func (c *rdpRecording) markIncomplete() {
	// Not found once an uploaded recording was removed, which has nothing
	// left to mark.
	err := c.r.deps.Scratch.MarkIncomplete(c.sessionId)
	if c.r.deps.Events != nil {
		c.r.deps.Events(c.ctx, "worker.rdpRecording", "rdp session recording is incomplete",
			"session_id", c.sessionId, "marked", err == nil)
	}
}

// Close writes the summaries and finalises the recording, once. A failure is
// reported and keeps the scratch data.
func (c *rdpRecording) Close() error {
	c.once.Do(func() {
		c.r.recorded.Store(c.sessionId, struct{}{})
		ctx, cancel := context.WithTimeout(c.ctx, rdpRecordingFinalizeTimeout)
		defer cancel()
		written := errors.Join(
			c.connection.Close(),
			c.session.EncodeSummary(ctx, &bsr.BaseSessionSummary{Id: c.sessionId, ConnectionCount: 1, StartTime: c.start, EndTime: time.Now()}),
			c.session.Close(ctx),
		)
		res, err := c.r.deps.Finalizer.Finalize(ctx, c.sessionId)
		c.err = errors.Join(written, err)
		c.r.deps.Reporter.RecordingFinalized(ctx, c.sessionId, res, c.err)
	})
	return c.err
}

// Abandon drops the scratch data of a recording that holds no packet.
func (c *rdpRecording) Abandon() {
	c.once.Do(func() {
		if c.connection != nil {
			_ = c.connection.Close()
		}
		if c.session != nil {
			_ = c.session.Close(c.ctx)
		}
		_ = c.r.deps.Scratch.Discard(c.sessionId)
	})
}
