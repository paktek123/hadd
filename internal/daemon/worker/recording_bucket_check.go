// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"strings"

	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
)

// bucketCheckObject is the marker written under the session id. A write is
// the one check that works with a write-only, prefix-scoped credential, and it
// proves the right the upload needs.
const bucketCheckObject = ".reachable"

// bucketWriteCheck implements sshproxy.BucketChecker with the same source the
// upload uses. Every failure is ErrRecordingBucketUnavailable.
type bucketWriteCheck struct{ buckets RecordingBucketSource }

var _ sshproxy.BucketChecker = bucketWriteCheck{}

// CheckBucket writes the marker object of a session.
func (c bucketWriteCheck) CheckBucket(ctx context.Context, sessionId string) error {
	if isNilIface(c.buckets) {
		return ErrRecordingBucketUnavailable
	}
	bs, err := c.buckets.Open(ctx, sessionId)
	if err != nil || isNilSession(bs) {
		return ErrRecordingBucketUnavailable
	}
	err = bs.Put(ctx, bucketCheckObject, strings.NewReader("recording storage check\n"))
	if cerr := bs.Close(); err != nil || cerr != nil {
		return ErrRecordingBucketUnavailable
	}
	return nil
}
