# tosijs-encrypt

A simple, zero-dependency library for generating keys, encrypting, and decrypting strings and bytes using the Web Crypto API.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## Features

- **Zero dependencies** - Uses only the native Web Crypto API
- **TypeScript first** - Full type definitions included
- **AES-256-GCM** encryption - Industry standard authenticated encryption
- **Secure by default** - Fresh IV generated for each encryption (safe for multiple messages per key)
- **Async/await** - Non-blocking cryptographic operations
- **Simple API** - `generateKey`, then `encrypt`/`decrypt` for strings or `encryptBytes`/`decryptBytes` for bytes

## Requirements

- Modern browser with [SubtleCrypto support](https://caniuse.com/?search=SubtleCrypto) (all major browsers)
- **HTTPS context required** - The Web Crypto API is only available in secure contexts
- Node.js 22+ or Bun (with built-in Web Crypto support)
- TypeScript 5.7+ if you use the type definitions (since 2.1: the byte functions return `Uint8Array<ArrayBuffer>`; older versions report `TS2315`, unless `skipLibCheck` is on)

## Installation

```bash
npm install tosijs-encrypt
```

## Usage

```typescript
import { generateKey, encrypt, decrypt } from 'tosijs-encrypt'

// Generate a key once, use it for multiple messages
const key = await generateKey()

// Encrypt multiple messages with the same key (safe!)
const encrypted1 = await encrypt('first secret', key)
const encrypted2 = await encrypt('second secret', key)

// Decrypt
const decrypted1 = await decrypt(encrypted1, key)
const decrypted2 = await decrypt(encrypted2, key)
```

Files, images and archives go through the byte functions (2.1+), with no base64 in between
(each base64 pass makes a stored value a third larger):

```typescript
import { generateKey, encryptBytes, decryptBytes } from 'tosijs-encrypt'

const key = await generateKey()

// Any Uint8Array, e.g. new Uint8Array(await file.arrayBuffer())
const photo = new Uint8Array([0xff, 0xd8, 0xff, 0xe0])

const encrypted = await encryptBytes(photo, key) // a Uint8Array, 33 bytes longer: store it as is
const decrypted = await decryptBytes(encrypted, key) // the original bytes
```

## API

### `generateKey(): Promise<EncryptionKey>`

Generates a new cryptographically secure AES-256-GCM key (32 random bytes).

```typescript
const key = await generateKey()
// { key: "base64-encoded-key" }
```

### `encrypt(plaintext: string, key: EncryptionKey): Promise<string>`

Encrypts a plaintext string. A fresh random IV is generated for each call and embedded in the output.
Throws `Invalid key: …` if the key isn't base64 that decodes to exactly 32 bytes, and (2.1+)
`Invalid data: expected a string …` if it's given bytes (a typed array, `DataView`,
`ArrayBuffer`, `SharedArrayBuffer`, `Blob` or `File`), which it would otherwise turn into text.
For strings of hundreds of megabytes use `encryptBytes`: past the engine's string limit,
`encrypt` rejects with a `RangeError` (2.1+; 2.0 could abort Node instead).

```typescript
const encrypted = await encrypt('secret message', key)
// Returns base64(header + IV + ciphertext); always starts with "VEpTRQ"
```

### `decrypt(ciphertext: string, key: EncryptionKey): Promise<string>`

Decrypts a ciphertext returned by `encrypt`. It throws:

- `Invalid key: …` for a malformed key. The key is checked first, so this wins even when
  the ciphertext is also unreadable.
- `Invalid data: expected a string …` (2.1+) when it's given bytes: use `decryptBytes`.
- `Unsupported format: …` when the input has no tosijs-encrypt header (including all data
  written by 1.x) or names a format version this release doesn't read (see Upgrading).
- A generic error if the ciphertext's IV or body was tampered with or truncated, or it was
  encrypted with a different key. These cases are deliberately indistinguishable.

The header is public, so naming a header problem reveals nothing about the key or content.
Plaintext is UTF-8: an unpaired surrogate in the input string comes back as U+FFFD.

```typescript
const decrypted = await decrypt(encrypted, key)
// Returns original plaintext
```

### `encryptBytes(data: Uint8Array, key: EncryptionKey): Promise<Uint8Array<ArrayBuffer>>` (2.1+)

Encrypts bytes. The result is header + IV + ciphertext, 33 bytes longer than the input, in a
buffer of exactly that size (so storing it, in IndexedDB say, stores nothing else). Any
`Uint8Array` works, including a Node `Buffer` and a view into a larger buffer, of which only
the view's bytes are encrypted. Wrap an `ArrayBuffer` first: `new Uint8Array(buffer)`.
Don't modify or transfer `data` until the promise settles: it is read after the key import.

Throws `Invalid key: …` as `encrypt` does, `Invalid data: expected a Uint8Array.` for anything
else (a string, an `ArrayBuffer`, a `DataView`, another kind of typed array), and
`Invalid data: its buffer is detached.` if `data`'s buffer was transferred before or during
the call.

### `decryptBytes(data: Uint8Array, key: EncryptionKey): Promise<Uint8Array<ArrayBuffer>>` (2.1+)

Decrypts bytes returned by `encryptBytes`, and returns the original bytes in a buffer of
exactly their size. It throws what `decrypt` does, plus `Invalid data: …` as `encryptBytes`
does; the key is checked first, then the argument, then the header. As with `encryptBytes`,
don't modify or transfer `data` until the promise settles: a buffer detached before the call
gets `Invalid data: …`, one detached during it the generic error.

### Strings and bytes are one format

A string ciphertext is exactly the base64 of a byte ciphertext, whose plaintext is the
string's UTF-8 bytes. So `decryptBytes` reads what `encrypt` wrote once it's base64-decoded,
`decrypt` reads what `encryptBytes` wrote once it's base64-encoded, and a stored value can move
between the two encodings without being re-encrypted:

```typescript
// Node and Bun
const asBytes = new Uint8Array(Buffer.from(stringCiphertext, 'base64'))
const asString = Buffer.from(byteCiphertext).toString('base64')

// Browsers that have them (Baseline 2025)
const asBytes2 = Uint8Array.fromBase64(stringCiphertext)
const asString2 = byteCiphertext.toBase64()
```

### `EncryptionKey` Interface

The key object returned by `generateKey()` can be easily serialized and stored:

```typescript
interface EncryptionKey {
  /** The base64-encoded AES-256 key (32 bytes once decoded) */
  key: string
}
```

## Upgrading to 2.0

2.0 changes the ciphertext format, and **can't decrypt data written by 1.x**. `decrypt` refuses
it with `Unsupported format: …` (not the generic error), so a cache can treat that as a miss
and refetch.

Data you need to keep must be re-encrypted. Install 1.x alongside 2.0 under an alias,
re-encrypt each record, then remove the alias:

```bash
npm install tosijs-encrypt@^2 tosijs-encrypt-v1@npm:tosijs-encrypt@^1.1.0
```

```typescript
import { encrypt } from 'tosijs-encrypt'
import { decrypt as decryptV1 } from 'tosijs-encrypt-v1'

const migrated = await encrypt(await decryptV1(oldCiphertext, key), key)
```

1.x data under a 16- or 24-byte key needs a new key as well: 2.0 accepts only 32-byte keys, and
`decrypt` rejects a short key with `Invalid key: …` before it looks at the data. Decrypt with
the old key and encrypt with one from `generateKey()`.

**Mixed versions.** 1.x reports 2.0 data as the generic `Failed to decrypt the message. Check
the key.`, not as a format error. If 1.x and 2.0 clients share a store (browser tabs open
across a deploy, a rollback, several services), keep them apart. Either name the store by major
version, or have 1.x code skip entries that start with `VEpTRQ` (every 2.0 ciphertext does).
Otherwise each side keeps treating the other's entries as misses until the old clients are gone.

Also in 2.0:

- `decrypt` accepts only 32-byte keys. Keys from `generateKey()` always were.
- Node.js 22+ is required (Node 20 is end-of-life).

See the [CHANGELOG](https://github.com/tonioloewald/tosijs-encrypt/blob/main/CHANGELOG.md).

## Ciphertext format

```
"TJSE" ‖ version (1 byte) ‖ IV (12 bytes) ‖ AES-GCM ciphertext ‖ tag (16 bytes)
```

`encryptBytes` returns that; `encrypt` returns its base64, encrypting the string's UTF-8 bytes.

The 5-byte header names the format, so a future algorithm or layout can be told apart from
this one. It is authenticated as AES-GCM associated data, so it can't be stripped or changed
without decryption failing. 2.0 writes and reads version 1, as strings and, since 2.1, as bytes. 1.x wrote
`base64(IV ‖ ciphertext)` with no header (version 0).

## Security

- **AES-256-GCM** provides both confidentiality and authenticity (authenticated encryption)
- **AES-256 only** - keys must decode to exactly 32 bytes; 16- and 24-byte keys (AES-128/192) are rejected rather than silently accepted
- **Unique IV per message** - Each `encrypt()` or `encryptBytes()` call generates a fresh random 12-byte IV, making it safe to encrypt many messages with the same key: up to about 2^32 per key (NIST SP 800-38D §8.3); rotate keys well before that
- **IV is not secret** - It's stored in the ciphertext and extracted automatically during decryption
- **Versioned, authenticated header** - The format version is covered by the GCM tag
- **Store keys securely** - Never expose keys in client-side code or version control
- **HTTPS required** - The Web Crypto API only works in secure contexts

## Quantum resistance

AES-256 is considered safe against known quantum attacks: Grover's algorithm halves its effective
strength to about 128 bits. The quantum risk lies in **how you share keys**. Wrapping a key with
RSA or ECDH, or deriving it from a weak password, exposes it to harvest-now-decrypt-later attacks.
Hybrid post-quantum key sharing (X-Wing) is being considered for a future version.

## References

- [SubtleCrypto documentation (MDN)](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)
- [Browser support for SubtleCrypto](https://caniuse.com/?search=SubtleCrypto)
- [Comparing Quantum-Resistant Cryptographic Algorithms](https://dl.acm.org/doi/10.1145/3745812.3745888)

## Licence

Code is [Apache-2.0](LICENSE). Documentation and other content, including the code samples in
the docs, are [CC0 1.0](LICENSE-CONTENT): public domain, no attribution needed. What you make
with it is yours. Versions 1.0.0, 1.1.0 and 2.0.0 were released under the MIT licence and remain so.
