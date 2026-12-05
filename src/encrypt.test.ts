import { test, expect, describe, spyOn } from 'bun:test'
import { generateKey, encrypt, decrypt, type EncryptionKey } from './encrypt'

// Wrong key, tampering and truncation must be indistinguishable (no error oracle).
const DECRYPT_FAILED = 'Failed to decrypt the message. Check the key.'
const UNSUPPORTED =
  "Unsupported format: no tosijs-encrypt header (data written by 1.x has none and can't be read)."

const toBytes = (base64: string) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))
const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes))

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
  // error names public structure (key shape, header bytes), so it can't become an oracle.
  // Adding an error means adding it here, on purpose.
  test('the set of distinguishable errors is closed', async () => {
    const source = await Bun.file(new URL('./encrypt.ts', import.meta.url)).text()
    const errors = [...source.matchAll(/new Error\(\s*([^\n]*)/g)].map((m) =>
      m[1]!.replace(/^[`'"]/, '').slice(0, 30)
    )
    expect(errors.length).toBeGreaterThan(0)
    expect(errors.sort()).toEqual(
      [
        // key shape (public)
        'Invalid key: expected { key: s',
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
    expect(Object.keys(mod).sort()).toEqual(['decrypt', 'encrypt', 'generateKey'])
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

  test('the README usage example runs as written', async () => {
    const readme = await Bun.file(new URL('../README.md', import.meta.url)).text()
    const usage = readme.split('## Usage')[1]?.match(/```typescript\n([\s\S]*?)```/)?.[1]
    expect(usage).toBeTruthy()

    const body = usage!.replace(/^import .*$/m, '') +
      '\nreturn { decrypted1, decrypted2 }'
    const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor
    const run = new AsyncFunction('generateKey', 'encrypt', 'decrypt', body)
    expect(await run(generateKey, encrypt, decrypt)).toEqual({
      decrypted1: 'first secret',
      decrypted2: 'second secret',
    })
  })
})
