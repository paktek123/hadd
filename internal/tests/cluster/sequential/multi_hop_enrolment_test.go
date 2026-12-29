// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sequential

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Workers enrol and report through another worker.
func TestMultiHopEnrolment(t *testing.T) {
	ctx := context.Background()
	tc := controller.NewTestController(t, nil)
	intermediate := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Name:             "intermediate",
		WorkerAuthKms:    tc.Config().WorkerAuthKms,
		InitialUpstreams: tc.ClusterAddrs(),
	})
	t.Cleanup(intermediate.Shutdown)

	_, childId := worker.NewAuthorizedPkiTestWorker(t, tc.ServersRepo(), "pki-child", intermediate.ProxyAddrs())
	kmsChild := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Name:             "kms-child",
		WorkerAuthKms:    tc.Config().WorkerAuthKms,
		InitialUpstreams: intermediate.ProxyAddrs(),
	})
	t.Cleanup(kmsChild.Shutdown)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		workers, err := tc.ServersRepo().ListWorkers(ctx, []string{"global"})
		require.NoError(c, err)
		var reported []string
		for _, w := range workers {
			if w.GetLastStatusTime() == nil {
				continue
			}
			if w.GetPublicId() == childId {
				reported = append(reported, "pki-child")
				continue
			}
			reported = append(reported, w.GetName())
		}
		assert.ElementsMatch(c, []string{"intermediate", "pki-child", "kms-child"}, reported)
	}, 45*time.Second, time.Second)
}
