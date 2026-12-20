'use strict';
// VULNERABLE recursive deep merge, the shape of lodash.merge < 4.17.11,
// jQuery.extend(true, ...) < 3.4.0, hoek < 5.0.3, and countless hand-rolled versions.
//
// For key "__proto__", target["__proto__"] is Object.prototype (the getter on
// Object.prototype returns the object's prototype). Merging into it writes
// properties onto the prototype that EVERY plain object inherits from.
function isObject(v) {
  return v !== null && typeof v === 'object';
}

function deepMerge(target, source) {
  for (const key in source) {                       // BUG: no key filtering
    if (isObject(source[key])) {
      if (!isObject(target[key])) target[key] = {};
      deepMerge(target[key], source[key]);          // target["__proto__"] === Object.prototype
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = { deepMerge };
