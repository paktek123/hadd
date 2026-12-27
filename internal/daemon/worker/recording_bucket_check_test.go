// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type checkBucket struct {
	openErr, putErr, closeErr error
	puts                      []string
}

func (b *checkBucket) Open(context.Context, string) (RecordingBucketSession, error) {
	if b.openErr != nil {
		return nil, b.openErr
	}
	return b, nil
}

func (b *checkBucket) Put(_ context.Context, rel string, _ io.Reader) error {
	b.puts = append(b.puts, rel)
	return b.putErr
}

func (b *checkBucket) Close() error { return b.closeErr }

func TestBucketWriteCheck(t *testing.T) {
	ctx := context.Background()
	ok := &checkBucket{}
	require.NoError(t, bucketWriteCheck{ok}.CheckBucket(ctx, "s_1"))
	assert.Equal(t, []string{bucketCheckObject}, ok.puts)

	canary := errors.New("canary")
	for name, b := range map[string]RecordingBucketSource{
		"none":  nil,
		"open":  &checkBucket{openErr: canary},
		"put":   &checkBucket{putErr: canary},
		"close": &checkBucket{closeErr: canary},
	} {
		assert.Equal(t, ErrRecordingBucketUnavailable, bucketWriteCheck{b}.CheckBucket(ctx, "s_1"), name)
	}
}
