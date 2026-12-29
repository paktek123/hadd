// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestSshHostKeyFor(t *testing.T) {
	ctx := context.Background()
	in, err := anypb.New(&pbs.SshSessionInput{})
	require.NoError(t, err)
	a, err := sshHostKeyFor(ctx, in)
	require.NoError(t, err)
	b, err := sshHostKeyFor(ctx, in)
	require.NoError(t, err)
	assert.NotEqual(t, a.AuthorizedKey, b.AuthorizedKey, "one key per connection")
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.AuthorizedKey))
	require.NoError(t, err)
	assert.Equal(t, a.Signer.PublicKey().Marshal(), pub.Marshal())

	book, err := anypb.New(&pbs.SshRunbookSessionInput{})
	require.NoError(t, err)
	c, err := sshHostKeyFor(ctx, book)
	require.NoError(t, err)
	assert.NotNil(t, c, "a runbook session is terminated by the ssh handler too")

	relay, err := anypb.New(&pbs.PlainRelaySessionInput{})
	require.NoError(t, err)
	for _, pc := range []*anypb.Any{nil, relay} {
		k, err := sshHostKeyFor(ctx, pc)
		require.NoError(t, err)
		assert.Nil(t, k)
	}
}
