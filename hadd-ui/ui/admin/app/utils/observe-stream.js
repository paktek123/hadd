// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import * as AsciinemaPlayer from 'asciinema-player';

/** The websocket subprotocol of the observer listener of a worker. */
export const OBSERVE_PROTOCOL = 'hadd-observe-v1';

/** The close reasons a worker sends. Other text is never shown. */
export const CLOSE_REASONS = [
  'session_ended',
  'invalid_request',
  'not_granted',
  'own_session',
  'session_not_live',
  'session_not_recorded',
  'masking_not_guaranteed',
  'no_moderator',
  'authorization_expired',
  'too_slow',
  'grant_removed',
  'worker_lost',
  'too_many_observers',
];

const ADDRESS = /^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$/;
const MAX_SIZE = 1000;

/**
 * Reports whether an address is a plain host, with or without a port, so that
 * it cannot change the scheme or the path of the request.
 * @param {string} address
 * @returns {boolean}
 */
export const isWorkerAddress = (address) =>
  typeof address === 'string' && ADDRESS.test(address);

const parseSize = (text) => {
  try {
    const { cols, rows } = JSON.parse(text);
    const valid = (n) => Number.isInteger(n) && n > 0 && n <= MAX_SIZE;
    return valid(cols) && valid(rows) ? { cols, rows } : null;
  } catch {
    return null;
  }
};

/**
 * Draws the output of a live session with the terminal emulator of the
 * recording player. Output only ever goes to the emulator, never into the page
 * as HTML.
 *
 * The token is sent as the first message and is not kept after that. A lost
 * connection is not retried.
 *
 * @param {Element} element - where the terminal is drawn
 * @param {object} options
 * @param {string} options.sessionId
 * @param {string[]} options.addresses - tried in order until one opens
 * @param {string} options.token
 * @param {function} options.onOpen
 * @param {function} options.onEnd - gets a close reason, or "unreachable"
 * @returns {function} closes the connection and removes the terminal
 */
export function watchSession(
  element,
  { sessionId, addresses, token, onOpen, onEnd },
) {
  let socket;
  let stopped = false;
  let secret = token;

  const driver = ({ feed, reset, setState }) => {
    const decoder = new TextDecoder();
    const connect = (index) => {
      if (stopped) return;
      if (index >= addresses.length) {
        secret = null;
        onEnd('unreachable');
        return;
      }
      let opened = false;
      socket = new WebSocket(
        `wss://${addresses[index]}/v1/observe/${encodeURIComponent(sessionId)}`,
        OBSERVE_PROTOCOL,
      );
      socket.binaryType = 'arraybuffer';
      socket.onopen = () => {
        opened = true;
        socket.send(secret);
        secret = null;
        setState('playing');
        onOpen();
      };
      socket.onmessage = ({ data }) => {
        if (typeof data === 'string') {
          const size = parseSize(data);
          if (size) reset(size.cols, size.rows);
        } else {
          feed(decoder.decode(data, { stream: true }));
        }
      };
      socket.onclose = ({ code, reason }) => {
        if (stopped) return;
        if (!opened) {
          connect(index + 1);
          return;
        }
        setState('stopped', { reason: 'ended' });
        onEnd(
          code === 1000 && CLOSE_REASONS.includes(reason)
            ? reason
            : 'worker_lost',
        );
      };
    };

    return {
      init: () => ({ cols: 80, rows: 24 }),
      play: () => connect(0),
    };
  };

  const player = AsciinemaPlayer.create(driver, element, {
    autoPlay: true,
    controls: false,
    fit: 'width',
  });

  return () => {
    stopped = true;
    secret = null;
    socket?.close();
    player.dispose();
  };
}
