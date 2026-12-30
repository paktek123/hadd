/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

/**
 * Returns text with every character other than printable ASCII and the line
 * feed written as \u{hex}, so that a command cannot hide or reorder what is
 * read. The API already answers this way; this does not rely on it.
 * @param {string} text
 * @return {string}
 */
export default function visibleText(text) {
  return String(text ?? '').replace(
    /[^\n -~]/gu,
    (character) => `\\u{${character.codePointAt(0).toString(16)}}`,
  );
}
