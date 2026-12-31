// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback

import (
	"archive/zip"
	"context"
	"io"
	"time"
)

// ScreenPackets gives the packets to the screen of an export.
func ScreenPackets(ctx context.Context, decoder BitmapDecoder, packets ...[]byte) {
	s := &screen{decoder: decoder, frames: &frames{zip: zip.NewWriter(io.Discard), interval: time.Hour}}
	for _, p := range packets {
		if len(p) > 1<<16 || s.packet(ctx, time.Unix(1, 0), p) != nil {
			return
		}
	}
}
