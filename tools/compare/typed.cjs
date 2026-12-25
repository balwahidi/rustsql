'use strict';
// Parameters with a type of their own: mysql2 sends all numbers as DOUBLE.
const encoder = require(require('path').join(__dirname, 'node_modules/mysql2/lib/packets/encode_parameter.js'));
const plain = encoder.toParameter;
encoder.toParameter = (v, ...all) => {
  const rest = all.slice(0, 3); // not the hint, which makes the type depend on the server
  if (!v || !v.typed) return plain(v, ...rest);
  if (v.typed === 'int') {
    const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(v.value));
    return { value: b, type: 8, length: 8, writer: function (x) { x.copy(this.buffer, this.offset); this.offset += 8; } };
  }
  const type = { decimal: 246, string: 253, date: 10, datetime: 12, time: 11 }[v.typed];
  if (type === 246 || type === 253) {
    const p = plain(String(v.value), ...rest); return { ...p, type };
  }
  const n = v.value, neg = n.neg ? 1 : 0;
  let b;
  if (type === 11) { b = Buffer.alloc(9); b[0] = 8; b[1] = neg; b.writeUInt32LE(n.days || 0, 2); b[6] = n.h; b[7] = n.i; b[8] = n.s; }
  else { b = Buffer.alloc(type === 10 ? 5 : 8); b[0] = b.length - 1; b.writeUInt16LE(n.y, 1); b[3] = n.m; b[4] = n.d; if (type === 12) { b[5] = n.h; b[6] = n.i; b[7] = n.s; } }
  return { value: b, type, length: b.length, writer: function (x) { x.copy(this.buffer, this.offset); this.offset += x.length; } };
};

module.exports = require('mysql2/promise');
