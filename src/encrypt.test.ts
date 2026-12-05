import { test, expect, describe, spyOn } from 'bun:test'
import { runInNewContext } from 'node:vm'
import {
  generateKey,
  encrypt,
  decrypt,
  encryptBytes,
  decryptBytes,
  type EncryptionKey,
} from './encrypt'

// Wrong key, tampering and truncation must be indistinguishable (no error oracle).
const DECRYPT_FAILED = 'Failed to decrypt the message. Check the key.'
const UNSUPPORTED =
  "Unsupported format: no tosijs-encrypt header (data written by 1.x has none and can't be read)."

const INVALID_DATA = 'Invalid data: expected a Uint8Array.'
const INVALID_TEXT = 'Invalid data: expected a string (use encryptBytes/decryptBytes for bytes).'
const DETACHED = 'Invalid data: its buffer is detached.'
const FIXED_KEY = { key: 'vAXoO4PkK3oruhCCSpK1ZZBG8lX/1N1bY7v0Oy78umM=' }

const toBytes = (base64: string) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
const toBase64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64')
const utf8 = (text: string) => new TextEncoder().encode(text)

/** n random bytes (getRandomValues fills at most 65536 per call). */
const randomBytes = (n: number) => {
  const bytes = new Uint8Array(n)
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(bytes.subarray(i, i + 65536))
  return bytes
}

/** True when the array is the whole of its buffer: storing it stores nothing else. */
const ownsBuffer = (bytes: Uint8Array) =>
  bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength

describe('generateKey', () => {
  test('generates a valid key object', async () => {
    const key = await generateKey()

    expect(key).toBeTruthy()
    expect(key.key).toBeTruthy()
    expect(typeof key.key).toBe('string')
  })

  test('generates unique keys each time', async () => {
    const key1 = await generateKey()
    const key2 = await generateKey()

    expect(key1.key).not.toBe(key2.key)
  })

  test('generates keys with correct base64 format', async () => {
    const key = await generateKey()

    // Base64 should not throw when decoded
    expect(() => atob(key.key)).not.toThrow()

    // AES-256 key is 32 bytes, base64 encoded
    const keyBytes = atob(key.key)
    expect(keyBytes.length).toBe(32)
  })

  test('key object does not contain IV (IV is per-message)', async () => {
    const key = await generateKey()

    expect('iv' in key).toBe(false)
  })
})

describe('encrypt', () => {
  test('encrypts plaintext to different ciphertext', async () => {
    const key = await generateKey()
    const plainText = 'Hello, World!'
    const encrypted = await encrypt(plainText, key)

    expect(encrypted).toBeTruthy()
    expect(encrypted).not.toBe(plainText)
  })

  test('produces valid base64 output', async () => {
    const key = await generateKey()
    const encrypted = await encrypt('test message', key)

    expect(() => atob(encrypted)).not.toThrow()
  })

  test('encrypts empty string', async () => {
    const key = await generateKey()
    const encrypted = await encrypt('', key)

    expect(encrypted).toBeTruthy()
  })

  test('encrypts unicode characters', async () => {
    const key = await generateKey()
    const plainText = 'Hello 🌍 世界'
    const encrypted = await encrypt(plainText, key)
    const decrypted = await decrypt(encrypted, key)

    expect(decrypted).toBe(plainText)
  })

  test('same plaintext produces different ciphertext each time (unique IV)', async () => {
    const key = await generateKey()
    const plainText = 'same message'

    const encrypted1 = await encrypt(plainText, key)
    const encrypted2 = await encrypt(plainText, key)
    const encrypted3 = await encrypt(plainText, key)

    // All should be different due to unique IVs
    expect(encrypted1).not.toBe(encrypted2)
    expect(encrypted2).not.toBe(encrypted3)
    expect(encrypted1).not.toBe(encrypted3)

    // But all should decrypt to the same plaintext
    expect(await decrypt(encrypted1, key)).toBe(plainText)
    expect(await decrypt(encrypted2, key)).toBe(plainText)
    expect(await decrypt(encrypted3, key)).toBe(plainText)
  })

  test('output is header (TJSE, version 1) + 12-byte IV + ciphertext + 16-byte tag', async () => {
    const key = await generateKey()
    const encrypted = await encrypt('test', key)
    const decoded = atob(encrypted)

    expect(encrypted.startsWith('VEpTRQ')).toBe(true)
    expect(decoded.slice(0, 5)).toBe('TJSE\x01')
    expect(decoded.length).toBe(5 + 12 + 'test'.length + 16)
  })
})

describe('decrypt', () => {
  test('decrypts to original plaintext', async () => {
    const key = await generateKey()
    const plainText = 'Mr Watson I need you'
    const encrypted = await encrypt(plainText, key)
    const decrypted = await decrypt(encrypted, key)

    expect(decrypted).toBe(plainText)
  })

  test('decrypts empty string', async () => {
    const key = await generateKey()
    const encrypted = await encrypt('', key)
    const decrypted = await decrypt(encrypted, key)

    expect(decrypted).toBe('')
  })

  test('decrypts long text', async () => {
    const key = await generateKey()
    const plainText = 'a'.repeat(10000)
    const encrypted = await encrypt(plainText, key)
    const decrypted = await decrypt(encrypted, key)

    expect(decrypted).toBe(plainText)
  })

  test('fails with wrong key', async () => {
    const key1 = await generateKey()
    const key2 = await generateKey()
    const encrypted = await encrypt('secret', key1)

    await expect(decrypt(encrypted, key2)).rejects.toThrow(DECRYPT_FAILED)
  })

  test('fails with tampered ciphertext', async () => {
    const key = await generateKey()
    const encrypted = await encrypt('secret', key)

    // Tamper with the ciphertext
    const tampered = encrypted.slice(0, -4) + 'XXXX'

    await expect(decrypt(tampered, key)).rejects.toThrow(DECRYPT_FAILED)
  })

  test('fails the same way when the IV, the body or the length is tampered with', async () => {
    const key = await generateKey()
    const bytes = toBytes(await encrypt('a secret long enough to have a body', key))
    const flip = (at: number) => {
      const copy = bytes.slice()
      copy[at]! ^= 1
      return toBase64(copy)
    }

    await expect(decrypt(flip(5), key)).rejects.toThrow(DECRYPT_FAILED) // IV
    await expect(decrypt(flip(20), key)).rejects.toThrow(DECRYPT_FAILED) // body
    await expect(decrypt(toBase64(Uint8Array.of(...bytes, 0)), key)).rejects.toThrow(
      DECRYPT_FAILED
    ) // trailing byte
    await expect(
      decrypt(toBase64(Uint8Array.of(...bytes.subarray(0, 5), ...bytes)), key)
    ).rejects.toThrow(DECRYPT_FAILED) // header duplicated
  })

  test('fails with truncated data', async () => {
    const key = await generateKey()
    const encrypted = await encrypt('secret', key)

    // Truncate to less than IV size
    const truncated = encrypted.slice(0, 8)

    await expect(decrypt(truncated, key)).rejects.toThrow(DECRYPT_FAILED)
  })

  test('fails the same way for header-only and header+IV-only ciphertext', async () => {
    const key = await generateKey()

    await expect(decrypt(btoa('TJSE\x01'), key)).rejects.toThrow(DECRYPT_FAILED)
    await expect(decrypt(btoa('TJSE\x01' + 'x'.repeat(12)), key)).rejects.toThrow(
      DECRYPT_FAILED
    )
  })
})

describe('round-trip', () => {
  test('handles special characters', async () => {
    const key = await generateKey()
    const testCases = [
      'simple text',
      '12345',
      '!@#$%^&*()',
      'line1\nline2\ttab',
      '"quotes" and \'apostrophes\'',
      '<html>&amp;</html>',
    ]

    for (const plainText of testCases) {
      const encrypted = await encrypt(plainText, key)
      const decrypted = await decrypt(encrypted, key)
      expect(decrypted).toBe(plainText)
    }
  })

  test('input is UTF-8: an unpaired surrogate comes back as U+FFFD', async () => {
    const key = await generateKey()
    expect(await decrypt(await encrypt('a\uD800b', key), key)).toBe('a\uFFFDb')
  })

  test('multiple messages with same key', async () => {
    const key = await generateKey()

    // This is now safe - each encrypt() uses a unique IV
    const messages = [
      'First message',
      'Second message',
      'Third message',
      'Fourth message',
    ]

    const encrypted = await Promise.all(
      messages.map((msg) => encrypt(msg, key))
    )

    const decrypted = await Promise.all(
      encrypted.map((enc) => decrypt(enc, key))
    )

    expect(decrypted).toEqual(messages)
  })
})

describe('bytes', () => {
  test('round-trips bytes, with no base64 in between', async () => {
    const key = await generateKey()
    const data = randomBytes(1_000_000)
    const encrypted = await encryptBytes(data, key)

    expect(encrypted).toBeInstanceOf(Uint8Array)
    expect(encrypted.length).toBe(data.length + 33)
    expect(await decryptBytes(encrypted, key)).toEqual(data)
  })

  test('output is header (TJSE, version 1) + 12-byte IV + ciphertext + 16-byte tag', async () => {
    const key = await generateKey()
    const encrypted = await encryptBytes(Uint8Array.of(1, 2, 3, 4), key)

    expect([...encrypted.subarray(0, 5)]).toEqual([0x54, 0x4a, 0x53, 0x45, 1])
    expect(encrypted.length).toBe(5 + 12 + 4 + 16)
  })

  test('round-trips empty bytes', async () => {
    const key = await generateKey()
    const encrypted = await encryptBytes(new Uint8Array(0), key)

    expect(encrypted.length).toBe(33)
    expect(await decryptBytes(encrypted, key)).toEqual(new Uint8Array(0))
  })

  test('same bytes produce different ciphertext each time (unique IV)', async () => {
    const key = await generateKey()
    const data = utf8('same bytes')

    expect(await encryptBytes(data, key)).not.toEqual(await encryptBytes(data, key))
  })

  test('both results own exactly-sized buffers (IndexedDB stores the whole buffer)', async () => {
    const key = await generateKey()
    const encrypted = await encryptBytes(randomBytes(100), key)
    const decrypted = await decryptBytes(encrypted, key)

    expect(ownsBuffer(encrypted)).toBe(true)
    expect(ownsBuffer(decrypted)).toBe(true)
  })

  test('encrypts only a view\'s bytes, and decrypts a ciphertext held in a view', async () => {
    const key = await generateKey()
    const page = randomBytes(64)
    const view = page.subarray(10, 30)
    const encrypted = await encryptBytes(view, key)

    expect(await decryptBytes(encrypted, key)).toEqual(view)

    const packed = new Uint8Array(7 + encrypted.length + 9)
    packed.set(encrypted, 7)
    const held = packed.subarray(7, 7 + encrypted.length)
    expect(await decryptBytes(held, key)).toEqual(view)
  })

  test('accepts any Uint8Array over any kind of buffer', async () => {
    const key = await generateKey()
    const content = Uint8Array.of(1, 2, 3, 4, 5, 6)
    const buffers: Record<string, (n: number) => ArrayBufferLike> = {
      plain: (n) => new ArrayBuffer(n),
      shared: (n) => new SharedArrayBuffer(n),
      resizable: (n) => new ArrayBuffer(n, { maxByteLength: n * 2 }),
      'growable shared': (n) => new SharedArrayBuffer(n, { maxByteLength: n * 2 }),
    }
    const views: Record<string, (buffer: ArrayBufferLike) => Uint8Array> = {
      Uint8Array: (buffer) => new Uint8Array(buffer),
      Buffer: (buffer) => Buffer.from(buffer), // shares the buffer's memory; slice() would too
      'another realm': (buffer) => runInNewContext('new Uint8Array(buffer)', { buffer }),
    }
    expect(views['another realm']!(new ArrayBuffer(1)) instanceof Uint8Array).toBe(false)

    for (const [bufferKind, makeBuffer] of Object.entries(buffers)) {
      for (const [viewKind, makeView] of Object.entries(views)) {
        const label = `${viewKind} over a ${bufferKind} buffer`
        const data = makeView(makeBuffer(content.length))
        data.set(content)
        const encrypted = await encryptBytes(data, key)
        expect(await decryptBytes(encrypted, key), label).toEqual(content)

        const held = makeView(makeBuffer(encrypted.length))
        held.set(encrypted)
        expect(await decryptBytes(held, key), label).toEqual(content)
      }
    }
  })

  test('refuses a detached buffer, whether detached before the call or during it', async () => {
    const key = await generateKey()
    const before = Uint8Array.of(1, 2, 3)
    before.buffer.transfer()
    await expect(encryptBytes(before, key)).rejects.toThrow(DETACHED)
    await expect(decryptBytes(before, key)).rejects.toThrow(DETACHED)

    // detached after the synchronous checks, before Web Crypto reads it (it would read empty)
    const during = randomBytes(64)
    const encrypting = encryptBytes(during, key)
    during.buffer.transfer()
    await expect(encrypting).rejects.toThrow(DETACHED)

    const ciphertext = await encryptBytes(randomBytes(64), key)
    const decrypting = decryptBytes(ciphertext, key)
    ciphertext.buffer.transfer()
    await expect(decrypting).rejects.toThrow(DECRYPT_FAILED)
  })

  test('authenticates the header it checked, even if the caller changes it mid-call', async () => {
    // A ciphertext authenticated under a (hypothetical) version 2 header, presented as
    // version 1, then switched to 2 after the header check but before Web Crypto runs.
    const v2Header = Uint8Array.of(0x54, 0x4a, 0x53, 0x45, 2)
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aes = await crypto.subtle.importKey('raw', toBytes(FIXED_KEY.key), 'AES-GCM', false, [
      'encrypt',
    ])
    const body = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: v2Header },
      aes,
      utf8('version 2 plaintext')
    )
    const presented = Uint8Array.of(0x54, 0x4a, 0x53, 0x45, 1, ...iv, ...new Uint8Array(body))

    const decrypting = decryptBytes(presented, FIXED_KEY)
    presented[4] = 2
    await expect(decrypting).rejects.toThrow(DECRYPT_FAILED)
  })

  test('refuses anything but a Uint8Array, with a distinct error', async () => {
    const key = await generateKey()
    const ciphertext = await encryptBytes(utf8('x'), key)
    const bad = [
      'a string',
      ciphertext.buffer, // an ArrayBuffer: wrap it in a Uint8Array
      [...ciphertext],
      new DataView(ciphertext.buffer),
      new Uint8ClampedArray(ciphertext),
      new Int8Array(ciphertext),
      null,
      undefined,
      // spoofed: the check reads the typed array's internal name, not Symbol.toStringTag
      Object.defineProperty(new DataView(new ArrayBuffer(8)), Symbol.toStringTag, {
        value: 'Uint8Array',
      }),
      { [Symbol.toStringTag]: 'Uint8Array', length: 3, 0: 1, 1: 2, 2: 3 },
      new Proxy(new Uint8Array(3), {}),
    ]
    for (const data of bad) {
      await expect(encryptBytes(data as unknown as Uint8Array, key)).rejects.toThrow(INVALID_DATA)
      await expect(decryptBytes(data as unknown as Uint8Array, key)).rejects.toThrow(INVALID_DATA)
    }
  })

  test('checks the key before the data, and the data before the header', async () => {
    await expect(encryptBytes('x' as unknown as Uint8Array, { key: 'AAAA' })).rejects.toThrow(
      'Invalid key: expected 32 bytes (AES-256), got 3.'
    )
    await expect(decryptBytes('x' as unknown as Uint8Array, { key: 'AAAA' })).rejects.toThrow(
      'Invalid key: expected 32 bytes (AES-256), got 3.'
    )
    await expect(encryptBytes(utf8('x'), { key: 'not base64!' })).rejects.toThrow(
      'Invalid key: not valid base64.'
    )
  })

  test('decryptBytes refuses 1.x data, other versions and header-less input', async () => {
    const key = { key: 'vAXoO4PkK3oruhCCSpK1ZZBG8lX/1N1bY7v0Oy78umM=' }
    const v0 = toBytes(
      'uA++JLWe7jYga2RUe5Ljdq1Xyr68rgOVTLMyizqIuPIPNRwFlyeIys5O+QNkD5+gEwcy4kGrHZSksBnOEBdolFuLsQ3lQquWJePS'
    )
    await expect(decryptBytes(v0, key)).rejects.toThrow(UNSUPPORTED)
    await expect(decryptBytes(new Uint8Array(0), key)).rejects.toThrow(UNSUPPORTED)
    await expect(decryptBytes(utf8('TJSE'), key)).rejects.toThrow(UNSUPPORTED)

    const v2 = await encryptBytes(utf8('x'), key)
    v2[4] = 2
    await expect(decryptBytes(v2, key)).rejects.toThrow(
      'Unsupported format: version 2 (this tosijs-encrypt reads version 1).'
    )
  })

  test('fails the same way for a wrong key, tampering and truncation', async () => {
    const key = await generateKey()
    const encrypted = await encryptBytes(randomBytes(64), key)
    const flip = (at: number) => {
      const copy = encrypted.slice()
      copy[at]! ^= 1
      return copy
    }

    await expect(decryptBytes(encrypted, await generateKey())).rejects.toThrow(DECRYPT_FAILED)
    await expect(decryptBytes(flip(5), key)).rejects.toThrow(DECRYPT_FAILED) // IV
    await expect(decryptBytes(flip(40), key)).rejects.toThrow(DECRYPT_FAILED) // body
    await expect(decryptBytes(flip(encrypted.length - 1), key)).rejects.toThrow(DECRYPT_FAILED) // tag
    await expect(decryptBytes(encrypted.subarray(0, -1), key)).rejects.toThrow(DECRYPT_FAILED)
    await expect(decryptBytes(encrypted.subarray(0, 17), key)).rejects.toThrow(DECRYPT_FAILED)
  })
})

describe('strings and bytes share one format', () => {
  // A string ciphertext is exactly base64 of a byte ciphertext, whose plaintext is the
  // string's UTF-8 bytes. Stored values can change encoding without being re-encrypted.
  const text = 'one format — héllo 🌍'

  test('decryptBytes reads what encrypt wrote, once base64-decoded', async () => {
    const key = await generateKey()
    const ciphertext = await encrypt(text, key)

    expect(await decryptBytes(toBytes(ciphertext), key)).toEqual(utf8(text))
  })

  test('decrypt reads what encryptBytes wrote, once base64-encoded', async () => {
    const key = await generateKey()
    const ciphertext = await encryptBytes(utf8(text), key)

    expect(await decrypt(toBase64(ciphertext), key)).toBe(text)
  })

  test('the string functions refuse bytes rather than turn them into text', async () => {
    const key = await generateKey()
    const bytes = Uint8Array.of(255, 216, 255, 224)
    // encrypt() would have stored "255,216,255,224", "[object ArrayBuffer]", "[object Blob]"…
    for (const data of [
      bytes,
      Buffer.from(bytes),
      bytes.buffer,
      new DataView(bytes.buffer),
      new Blob([bytes]),
      new File([bytes], 'photo.jpg'),
    ]) {
      await expect(encrypt(data as unknown as string, key)).rejects.toThrow(INVALID_TEXT)
    }
    // …and decrypt() would have blamed 1.x
    const byteCiphertext = await encryptBytes(bytes, key)
    await expect(decrypt(byteCiphertext as unknown as string, key)).rejects.toThrow(INVALID_TEXT)
  })

  test('decryptBytes reads the ciphertext written by 2.0.0', async () => {
    const key = { key: 'vAXoO4PkK3oruhCCSpK1ZZBG8lX/1N1bY7v0Oy78umM=' }
    const ciphertext = toBytes(
      'VEpTRQGbhqX4iKQFBfbLjdz/5DwGT9oY/hzFg6hWm3CTLXzI9QOYMDqsIpwYJxltPgdMg+I5u+hEzLD+vHma6ELhI/w11tQknrbBa7hfiDQ='
    )

    expect(await decryptBytes(ciphertext, key)).toEqual(
      utf8('written by tosijs-encrypt 2.0.0 — héllo 🌍')
    )
  })
})

describe('key validation', () => {
  // AES-GCM's importKey accepts 16/24/32-byte keys; anything but 32 would silently be
  // AES-128/192, breaking the AES-256 promise (about 64-bit against Grover for AES-128).
  const keyOf = (bytes: number): EncryptionKey => ({
    key: btoa(String.fromCharCode(...new Uint8Array(bytes).fill(7))),
  })

  for (const bytes of [16, 24, 31, 33, 0]) {
    test(`encrypt rejects a ${bytes}-byte key`, async () => {
      await expect(encrypt('x', keyOf(bytes))).rejects.toThrow(
        `Invalid key: expected 32 bytes (AES-256), got ${bytes}.`
      )
    })
  }

  for (const bytes of [16, 24, 31, 33, 0, 8]) {
    test(`decrypt rejects a ${bytes}-byte key`, async () => {
      const ciphertext = await encrypt('x', await generateKey())
      await expect(decrypt(ciphertext, keyOf(bytes))).rejects.toThrow(
        `Invalid key: expected 32 bytes (AES-256), got ${bytes}.`
      )
    })
  }

  test('rejects a missing or non-string key', async () => {
    for (const bad of [undefined, null, {}, { key: 123 }]) {
      await expect(encrypt('x', bad as unknown as EncryptionKey)).rejects.toThrow(
        'Invalid key: expected { key: string }.'
      )
      await expect(decrypt('AAAA', bad as unknown as EncryptionKey)).rejects.toThrow(
        'Invalid key: expected { key: string }.'
      )
    }
  })

  test('imports keys as non-extractable', async () => {
    const importKey = spyOn(crypto.subtle, 'importKey')
    try {
      const key = await generateKey()
      await decrypt(await encrypt('x', key), key)
      expect(importKey).toHaveBeenCalledTimes(2)
      for (const call of importKey.mock.calls) expect(call[3]).toBe(false)
    } finally {
      importKey.mockRestore()
    }
  })

  test('rejects a key that is not base64', async () => {
    await expect(encrypt('x', { key: 'not base64!' })).rejects.toThrow(
      'Invalid key: not valid base64.'
    )
    await expect(decrypt('AAAA', { key: 'not base64!' })).rejects.toThrow(
      'Invalid key: not valid base64.'
    )
  })
})

describe('format', () => {
  const key = { key: 'vAXoO4PkK3oruhCCSpK1ZZBG8lX/1N1bY7v0Oy78umM=' }

  test('decrypts a ciphertext written by tosijs-encrypt 2.0.0 (pins format version 1)', async () => {
    const ciphertext =
      'VEpTRQGbhqX4iKQFBfbLjdz/5DwGT9oY/hzFg6hWm3CTLXzI9QOYMDqsIpwYJxltPgdMg+I5u+hEzLD+vHma6ELhI/w11tQknrbBa7hfiDQ='

    expect(await decrypt(ciphertext, key)).toBe('written by tosijs-encrypt 2.0.0 — héllo 🌍')
  })

  test('refuses data written by 1.x with a distinct error', async () => {
    // a real 1.0.0 ciphertext: base64(IV ‖ ciphertext), no header
    const v0 =
      'uA++JLWe7jYga2RUe5Ljdq1Xyr68rgOVTLMyizqIuPIPNRwFlyeIys5O+QNkD5+gEwcy4kGrHZSksBnOEBdolFuLsQ3lQquWJePS'

    await expect(decrypt(v0, key)).rejects.toThrow(UNSUPPORTED)
  })

  test('checks the key before the header: 1.x data under a short key is a key error', async () => {
    // 1.0.0 data under a caller's 16-byte key (AES-128)
    const shortKey = { key: 'YZuiQWtm0G4oboFWljTx/w==' }
    const v0 =
      'SyVSLCTWF+IozIiiaMaU3zF2qB1RFL5D+qLosY/Gkt/uvM7lHDA9CakT6BJdH9T4MY21crTP6xJnKQ=='

    await expect(decrypt(v0, shortKey)).rejects.toThrow(
      'Invalid key: expected 32 bytes (AES-256), got 16.'
    )
  })

  test('refuses input that is empty, not base64, or too short to carry a header', async () => {
    for (const bad of ['', 'not base64!', btoa('TJSE')]) {
      await expect(decrypt(bad, key)).rejects.toThrow(UNSUPPORTED)
    }
  })

  test('names a format version it does not read', async () => {
    const bytes = toBytes(await encrypt('x', key))
    bytes[4] = 2

    await expect(decrypt(toBase64(bytes), key)).rejects.toThrow(
      'Unsupported format: version 2 (this tosijs-encrypt reads version 1).'
    )
  })

  test('authenticates the header as AES-GCM associated data', async () => {
    const bytes = toBytes(await encrypt('bound', key))
    const header = bytes.subarray(0, 5)
    const iv = bytes.subarray(5, 17)
    const body = bytes.subarray(17)
    const aes = await crypto.subtle.importKey('raw', toBytes(key.key), 'AES-GCM', false, [
      'decrypt',
    ])

    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: header }, aes, body)
    expect(new TextDecoder().decode(plain)).toBe('bound')
    // without the header as associated data, the same bytes don't authenticate
    await expect(crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aes, body)).rejects.toThrow()
  })
})

describe('errors', () => {
  // Only the generic catch-all messages may depend on the key or the plaintext. Every other
  // error names public structure (argument shape, header bytes), so it can't become an oracle.
  // Adding an error means adding it here, on purpose.
  //
  // Some steps sit outside the try blocks on purpose, so the engine's own errors (a
  // RangeError for a string too long, a TypeError for a Symbol) pass through them:
  // - before any crypto, on public input: key and argument checks, TextEncoder.encode,
  //   base64 decoding, the header check, byteData's copy;
  // - after authentication, on content the caller owns: TextDecoder.decode, base64 encoding.
  // Anything that runs on unauthenticated content belongs inside a try.
  test('the set of distinguishable errors is closed', async () => {
    const source = await Bun.file(new URL('./encrypt.ts', import.meta.url)).text()
    // any construction of an error: new Error(, Error(, new TypeError(, …
    const errors = [...source.matchAll(/\b(?:new\s+)?\w*Error\(\s*([^\n]*)/g)].map((m) =>
      m[1]!.replace(/^[`'"]/, '').slice(0, 30)
    )
    expect(errors.length).toBeGreaterThan(0)
    expect(errors.sort()).toEqual(
      [
        // argument shape (public)
        'Invalid key: expected { key: s',
        'Invalid data: expected a Uint8',
        'Invalid data: expected a strin',
        'DETACHED_DATA)',
        'DETACHED_DATA)',
        'Invalid key: not valid base64.',
        'Invalid key: expected ${KEY_BY',
        // header (public)
        'UNSUPPORTED_FORMAT)',
        'UNSUPPORTED_FORMAT)',
        'Unsupported format: version ${',
        // catch-alls: everything that depends on the key or the content
        'Failed to generate cryptograph',
        'Failed to encrypt the message.',
        'Failed to decrypt the message.',
      ].sort()
    )
  })
})

describe('module', () => {
  test('exports exactly the documented API', async () => {
    const mod = await import('../index.js')
    expect(Object.keys(mod).sort()).toEqual([
      'decrypt',
      'decryptBytes',
      'encrypt',
      'encryptBytes',
      'generateKey',
    ])
  })

  test('importing it has no side effects (no crypto calls, no console output)', async () => {
    const generate = spyOn(crypto.subtle, 'generateKey')
    const warn = spyOn(console, 'warn')
    try {
      await import(`./encrypt.ts?fresh=${Date.now()}`)
      await new Promise((resolve) => setTimeout(resolve, 10))
      expect(generate).not.toHaveBeenCalled()
      expect(warn).not.toHaveBeenCalled()
    } finally {
      generate.mockRestore()
      warn.mockRestore()
    }
  })
})

describe('package', () => {
  test('stays zero-dependency', async () => {
    const pkg = await Bun.file(new URL('../package.json', import.meta.url)).json()
    for (const field of [
      'dependencies',
      'peerDependencies',
      'optionalDependencies',
      'bundleDependencies',
      'bundledDependencies',
    ]) {
      expect(pkg[field] ?? {}).toEqual({})
    }
  })

  test('the README usage examples run as written', async () => {
    const readme = await Bun.file(new URL('../README.md', import.meta.url)).text()
    const usage = readme.split('## Usage')[1]?.split('\n## ')[0] ?? ''
    const [strings, bytes] = [...usage.matchAll(/```typescript\n([\s\S]*?)```/g)].map((m) =>
      m[1]!.replace(/^import .*$/m, '')
    )
    expect(strings).toBeTruthy()
    expect(bytes).toBeTruthy()

    const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor
    const api = ['generateKey', 'encrypt', 'decrypt', 'encryptBytes', 'decryptBytes']
    const run = (body: string) =>
      new AsyncFunction(...api, body)(generateKey, encrypt, decrypt, encryptBytes, decryptBytes)

    expect(await run(strings + '\nreturn { decrypted1, decrypted2 }')).toEqual({
      decrypted1: 'first secret',
      decrypted2: 'second secret',
    })
    const { photo, decrypted } = await run(bytes + '\nreturn { photo, decrypted }')
    expect(decrypted).toEqual(photo)
  })
})
