// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

import { modifier } from 'ember-modifier';

/**
 * Sets aria-current on the links inside the element that have the `active`
 * class, which Ember's LinkTo adds, so that screen readers can tell which
 * section is current (#1169).
 */
export default modifier((element) => {
  const mark = () => {
    for (const link of element.querySelectorAll('a')) {
      if (link.classList.contains('active')) {
        link.setAttribute('aria-current', 'true');
      } else {
        link.removeAttribute('aria-current');
      }
    }
  };
  mark();
  const observer = new MutationObserver(mark);
  observer.observe(element, {
    attributeFilter: ['class'],
    childList: true,
    subtree: true,
  });
  return () => observer.disconnect();
});
