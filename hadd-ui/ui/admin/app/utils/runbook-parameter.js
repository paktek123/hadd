/**
 * Copyright hadd contributors 2026
 * SPDX-License-Identifier: MIT
 */

const DEFAULT_MAX_LENGTH = 4096;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

// The pattern as a browser expression, or undefined when the browser may read
// it differently from the server (RE2). The server checks every value itself.
function pattern(source) {
  if (!source || source.includes('[[:') || source.includes('(?')) return;
  try {
    // Compiled alone first, so that an unbalanced group cannot leave the
    // anchors.
    new RegExp(source, 'u');
    return new RegExp(`^(?:${source})$`, 'u');
  } catch {
    return;
  }
}

/**
 * Checks a value as the controller does. Returns the translation key of the
 * problem, which never holds the value, or undefined.
 * @param {object} parameter a parameter of a runbook definition
 * @param {string} value
 * @return {string|undefined}
 */
export default function runbookParameterError(parameter, value) {
  const maxLength = parameter.max_length || DEFAULT_MAX_LENGTH;
  if (new TextEncoder().encode(value).length > maxLength) return 'too-long';
  if (CONTROL.test(value)) return 'control';
  switch (parameter.type) {
    case 'string':
      if (pattern(parameter.regex)?.test(value) === false) return 'pattern';
      return;
    case 'enum':
      if (!parameter.allowed_values?.includes(value)) return 'not-allowed';
      return;
    case 'int': {
      if (!/^[+-]?[0-9]+$/.test(value)) return 'not-integer';
      const number = BigInt(value);
      if (
        number < BigInt(parameter.min ?? 0) ||
        number > BigInt(parameter.max ?? 0)
      ) {
        return 'out-of-range';
      }
      return;
    }
    case 'bool':
      if (value !== 'true' && value !== 'false') return 'not-boolean';
  }
}
