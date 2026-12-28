'use strict';

function capitalize(str) {
  const s = String(str);
  return s.length ? s[0].toUpperCase() + s.slice(1) : s;
}

module.exports = { capitalize };
