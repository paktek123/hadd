// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { modifier } from 'ember-modifier';

/**
 * Moves focus to the element on Cmd+K or Ctrl+K (#670).
 */
export default modifier((element) => {
  const focus = (event) => {
    const { metaKey, ctrlKey, altKey, shiftKey, key } = event;
    if ((metaKey || ctrlKey) && !altKey && !shiftKey) {
      if (key.toLowerCase() === 'k') {
        event.preventDefault();
        element.focus();
      }
    }
  };
  document.addEventListener('keydown', focus);
  return () => document.removeEventListener('keydown', focus);
});
