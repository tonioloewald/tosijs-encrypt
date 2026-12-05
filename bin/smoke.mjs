// Smoke test of the BUILT package under plain Node (CI runs it on each supported Node).
// `bun test` exercises the source under Bun; this proves dist/ works where consumers run it.
// Usage: node bin/smoke.mjs   (after `bun run build`)
import assert from 'node:assert/strict'
import { generateKey, encrypt, decrypt, encryptBytes, decryptBytes } from '../dist/index.js'

const key = await generateKey()
const text = 'smoke — héllo 🌍'
const ciphertext = await encrypt(text, key)
assert.ok(ciphertext.startsWith('VEpTRQ'), 'ciphertext carries the format header')
assert.equal(await decrypt(ciphertext, key), text)

// Bytes, including a Buffer, and the one-format guarantee in both directions.
const data = Buffer.from(text)
const sealed = await encryptBytes(data, key)
assert.equal(sealed.length, data.length + 33)
assert.deepEqual(await decryptBytes(sealed, key), new Uint8Array(data))
assert.equal(await decrypt(Buffer.from(sealed).toString('base64'), key), text)
assert.deepEqual(
  await decryptBytes(new Uint8Array(Buffer.from(ciphertext, 'base64')), key),
  new Uint8Array(data)
)

// A ciphertext written by 2.0.0 under a fixed key: the format is the same on every runtime.
const fixedKey = { key: 'vAXoO4PkK3oruhCCSpK1ZZBG8lX/1N1bY7v0Oy78umM=' }
assert.equal(
  await decrypt(
    'VEpTRQGbhqX4iKQFBfbLjdz/5DwGT9oY/hzFg6hWm3CTLXzI9QOYMDqsIpwYJxltPgdMg+I5u+hEzLD+vHma6ELhI/w11tQknrbBa7hfiDQ=',
    fixedKey
  ),
  'written by tosijs-encrypt 2.0.0 — héllo 🌍'
)

// 1.x data is refused with the distinct error.
await assert.rejects(
  decrypt(
    'uA++JLWe7jYga2RUe5Ljdq1Xyr68rgOVTLMyizqIuPIPNRwFlyeIys5O+QNkD5+gEwcy4kGrHZSksBnOEBdolFuLsQ3lQquWJePS',
    fixedKey
  ),
  /^Error: Unsupported format: /
)

console.log(`smoke OK on Node ${process.versions.node}`)
