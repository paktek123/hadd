// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"

// StoragePluginClient returns the client the controller uses for the storage
// plugin with pluginId, or nil. A test can give it to a worker, so that the two
// share one in memory store.
func (tc *TestController) StoragePluginClient(pluginId string) plgpb.StoragePluginServiceClient {
	return tc.c.storagePlugins[pluginId]
}
