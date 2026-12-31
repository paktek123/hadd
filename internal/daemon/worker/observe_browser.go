// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"fmt"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
)

// newBrowserListener sets up the listener for browser observers, if the
// configuration has one. A configuration that is not complete is an error.
func (w *Worker) newBrowserListener() error {
	if w.conf.RawConfig == nil || w.conf.RawConfig.Worker == nil || w.conf.RawConfig.Worker.BrowserObserver == nil {
		return nil
	}
	c := w.conf.RawConfig.Worker.BrowserObserver
	handler, err := observe.WebHandler(&w.observers, w.confirmer, recordObservation, c.AllowedOrigins, observerTokenWait, observerRecheck)
	if err != nil {
		return fmt.Errorf("worker: browser_observer: allowed_origins must list https origins: %w", err)
	}
	listener, err := observe.NewWebListener(observe.WebConfig{
		ListenAddress:  c.ListenAddress,
		PublicAddress:  c.PublicAddress,
		TLSCertFile:    c.TlsCertFile,
		TLSKeyFile:     c.TlsKeyFile,
		AllowedOrigins: c.AllowedOrigins,
	}, handler)
	if err != nil {
		return err
	}
	w.browserListener = listener
	return nil
}
