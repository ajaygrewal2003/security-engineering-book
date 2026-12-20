'use strict';
// PATCHED deep merge.
//  1. Never traverse or assign the keys that reach a prototype.
//  2. Only copy the source's *own* enumerable properties.
//  3. Only recurse into plain objects (not arrays, Dates, class instances).
//  4. New intermediate objects have a null prototype, so even a missed key
//     can't climb to Object.prototype through them.
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(v) {
  if (v === null || typeof v !== 'object') return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {          // own enumerable keys only
    if (FORBIDDEN.has(key)) continue;
    const value = source[key];
    if (isPlainObject(value)) {
      const existing = Object.prototype.hasOwnProperty.call(target, key) ? target[key] : undefined;
      const dest = isPlainObject(existing) ? existing : Object.create(null);
      target[key] = deepMerge(dest, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

module.exports = { deepMerge };
