// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package proxy

import (
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
)

// sshHostKeyField is read by name: this module also builds against releases of
// the sdk module that do not have the field, where the key reads as missing
// and the connection is refused.
const sshHostKeyField = "ssh_host_public_key"

// pinHostKey hands the worker's host key to the callback.
func (p *ClientProxy) pinHostKey(result proto.Message) error {
	msg := result.ProtoReflect()
	var key string
	if fd := msg.Descriptor().Fields().ByName(sshHostKeyField); fd != nil {
		key = msg.Get(fd).String()
	}
	if key == "" {
		return errors.New("the worker sent no ssh host key to verify it with; upgrade the worker")
	}
	if err := p.hostKeyCallback(key); err != nil {
		return fmt.Errorf("pinning the worker's ssh host key: %w", err)
	}
	return nil
}
