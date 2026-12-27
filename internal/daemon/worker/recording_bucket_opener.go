// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path"
	"strings"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// NewPluginBucketOpener opens a session's bucket through the storage plugin
// client named by the controller. It fails closed with
// ErrRecordingBucketUnavailable for an unknown plugin name, a missing session
// id, bucket name, attributes or secret, or a secret that does not unmarshal.
// There is no fallback to another plugin or bucket.
//
// Plugins upload from a local file, so each object is staged in a private file
// in stagingDir that is removed when the upload returns. Only recording data is
// written there, never the credential.
func NewPluginBucketOpener(clients map[string]plgpb.StoragePluginServiceClient, stagingDir string) SessionBucketOpener {
	return func(_ context.Context, ref SessionBucketRef) (RecordingBucketSession, error) {
		client := clients[ref.StoragePluginName]
		if client == nil || stagingDir == "" || !validObjectSegment(ref.SessionId) ||
			ref.BucketName == "" || ref.Attributes == nil || len(ref.Secret) == 0 {
			return nil, ErrRecordingBucketUnavailable
		}
		secrets := &structpb.Struct{}
		if err := proto.Unmarshal(ref.Secret, secrets); err != nil || len(secrets.GetFields()) == 0 {
			return nil, ErrRecordingBucketUnavailable
		}
		return &pluginBucketSession{
			client:     client,
			stagingDir: stagingDir,
			sessionId:  ref.SessionId,
			bucket: &storagebuckets.StorageBucket{
				Id:           ref.BucketId,
				BucketName:   ref.BucketName,
				BucketPrefix: ref.BucketPrefix,
				Attributes:   ref.Attributes,
				Secrets:      secrets,
			},
		}, nil
	}
}

// validObjectSegment reports whether s is a single safe path segment.
func validObjectSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// pluginBucketSession holds the credential in memory until Close. It is not
// safe for concurrent use; the uploader writes one file at a time.
type pluginBucketSession struct {
	client     plgpb.StoragePluginServiceClient
	stagingDir string
	sessionId  string
	bucket     *storagebuckets.StorageBucket
}

// String redacts the credential.
func (s *pluginBucketSession) String() string { return "pluginBucketSession{redacted}" }

// GoString redacts the credential for %#v.
func (s *pluginBucketSession) GoString() string { return s.String() }

// Put stores r under <session id>/rel inside the bucket prefix and checks the
// checksum the plugin reports. Errors are one fixed value: a plugin error
// could echo the request, which holds the credential.
func (s *pluginBucketSession) Put(ctx context.Context, rel string, r io.Reader) error {
	if s.bucket == nil || r == nil || rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel ||
		rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, `\`) {
		return ErrRecordingBucketUnavailable
	}
	f, err := os.CreateTemp(s.stagingDir, "upload-*")
	if err != nil {
		return ErrRecordingBucketUnavailable
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), r)
	if cerr := f.Close(); err != nil || cerr != nil {
		return ErrRecordingBucketUnavailable
	}
	resp, err := s.client.PutObject(ctx, &plgpb.PutObjectRequest{
		Bucket: s.bucket,
		Key:    path.Join(s.sessionId, rel),
		Path:   f.Name(),
	})
	if err != nil || !bytes.Equal(resp.GetChecksumSha_256(), h.Sum(nil)) {
		return ErrRecordingBucketUnavailable
	}
	return nil
}

// Close drops the credential.
func (s *pluginBucketSession) Close() error {
	s.bucket = nil
	return nil
}
