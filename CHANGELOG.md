# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.1.0]

Adds a byte API. Two changes are breaking toward correctness, which practices allow in a
minor: they turn silent misbehavior, or an old compiler's error, into something you can see.

### Breaking

- **The type definitions need TypeScript 5.7+, or `skipLibCheck`.** The byte functions return
  `Uint8Array<ArrayBuffer>`. TypeScript 5.6 and older report `TS2315: Type 'Uint8Array' is not
  generic` on the package's types, even in code that uses only the string functions. That
  precise type is what lets a result go straight into a `Blob` or `crypto.subtle` under
  TypeScript 5.9+'s DOM types, which refuse a plain `Uint8Array`. CI type-checks a consumer
  with TypeScript 5.7.
- **`encrypt` and `decrypt` refuse bytes**: a typed array, `DataView`, `ArrayBuffer`,
  `SharedArrayBuffer`, `Blob` or `File` gets
  `Invalid data: expected a string (use encryptBytes/decryptBytes for bytes).` `encrypt` used to
  turn them into text and lose them (`"255,216,255,224"`, `"[object Blob]"`), and `decrypt`
  blamed 1.x. Other non-string values are still converted to text, as in 2.0; one that can't
  be now raises its own error (see Changed).

### Added

- **`encryptBytes(data, key)` and `decryptBytes(data, key)`: `Uint8Array` in, `Uint8Array`
  out, with no base64** (board #4826, asked for by textreceipts and tosijs-platform). For
  files, images and archives: putting a 15 MB PDF through the string API means base64 twice,
  about 27 MB stored, and three passes through strings. The result is 33 bytes longer than the
  input, in a buffer of exactly that size, so storing it (in IndexedDB, say) stores nothing
  else. Any `Uint8Array` is accepted: a Node `Buffer`, a view into a larger buffer (only its
  bytes are encrypted), one from another realm such as jsdom's, and views of shared or
  resizable buffers, which are copied because Web Crypto refuses them. Anything else gets
  `Invalid data: expected a Uint8Array.`, and a buffer detached before the call gets
  `Invalid data: its buffer is detached.`, as does one `encryptBytes` sees detached during the
  call (`decryptBytes` then fails with the generic error). The key is still checked first.
- **Strings and bytes are one format.** A string ciphertext is exactly base64 of a byte
  ciphertext, whose plaintext is the string's UTF-8 bytes. `decryptBytes` reads what `encrypt`
  wrote (2.0's output included) once it's base64-decoded, and the reverse, so stored values
  can change encoding without being re-encrypted, and there's one format to version. The
  string functions are built on the byte ones, and tests cross the two in both directions.

### Fixed

- **A string of more than about 400 MB no longer aborts Node.** Since 2.0.0, `encrypt` on one
  crashed the process inside Node's `btoa` (`FATAL ERROR: v8::ToLocalChecked Empty
  MaybeLocal`), with nothing to catch. Base64 is now encoded in chunks, so the oversized result
  raises a catchable `RangeError` instead, at no cost in speed. Use `encryptBytes` for payloads
  that large.

### Changed

- **The engine's own errors pass through steps that can't leak anything.** A string too long
  for the engine raises a `RangeError`, a plaintext that can't become a string (a `Symbol`) a
  `TypeError`, and one whose `toString` throws that error, where 2.0 gave the generic failure. Only work before any cryptography, on
  public input, or after authentication sits outside the generic wrapping, so these errors
  depend on nothing secret.

Size: `dist/index.js` 1715 B gzipped (2.0.1: 1238 B).

## [2.0.1]

The code is unchanged from 2.0.0.

### Changed

- **Licence: Apache-2.0 from this version; earlier versions remain MIT** (1.0.0, 1.1.0 and
  2.0.0). Documentation and other content are CC0 1.0 (`LICENSE-CONTENT`, now in the package).
  Apache-2.0 adds an explicit patent grant; the code is otherwise as permissive as before.

## [2.0.0]

### Breaking

- **New ciphertext format; 2.0 can't decrypt data written by 1.x.** Output is now
  `base64("TJSE" ‖ version ‖ IV ‖ ciphertext ‖ tag)`. The 5-byte header (magic plus format
  version 1) lets future formats be told apart, and it is authenticated as AES-GCM associated
  data, so it can't be stripped or swapped. Input without the header, which includes all 1.x
  data (unversioned, version 0), is refused with `Unsupported format: no tosijs-encrypt header
  (data written by 1.x has none and can't be read).`, distinct from the generic decrypt error.
  For a cache this is a miss: refetch and re-encrypt. To keep data, re-encrypt it with 1.x
  installed alongside under an npm alias (recipe in the README, "Upgrading to 2.0").
- **1.x reports 2.0 data as the generic `Failed to decrypt the message. Check the key.`** Keep
  1.x and 2.0 clients off a shared store, for example by naming it per major version, or by
  having 1.x skip entries that start with `VEpTRQ`.
- **`decrypt` accepts only 32-byte (AES-256) keys.** 1.1's read path for 16/24-byte keys is
  gone along with the 1.x format. The key is checked before the data, so 1.x data under such a
  key gets `Invalid key: …` rather than `Unsupported format`. Keys from `generateKey()` are
  unaffected.
- **Node.js 22+** (`engines`). Node 20 reached end-of-life on 2026-04-30.

### Added

- `decrypt` names a format version it doesn't read:
  `Unsupported format: version N (this tosijs-encrypt reads version 1).` Empty, non-base64 or
  header-less input gets the 1.x message above.

### Fixed

- **Types resolve under `moduleResolution: "node16"` / `"nodenext"`** (GitHub #1). 1.x's
  `dist/index.d.ts` re-exported `./src/encrypt` without a file extension, so those consumers
  got `TS2305: Module '"tosijs-encrypt"' has no exported member …` for every export. The
  re-export now names `./src/encrypt.js`, `exports` lists `types` first, and CI type-checks a
  `nodenext` consumer against the built package.

### Changed

- Large payloads encode to base64 13–16x faster (chunked instead of per byte; same output).
  Encrypting 50 MB spent 0.5 s (Bun) to 1.5 s (Node) building the base64 string.
- Publishing uses the current shared workflow (actions pinned to their Node 24 releases), and a
  CI workflow runs the tests, typecheck and build on every push, plus a smoke test of the built
  package on Node 22 and 24.

The generic error still covers a wrong key and any tampering with or truncation of the IV or
body (the header is public and checked first). The API and the `EncryptionKey` shape are
unchanged. Tests pin a real 2.0.0 ciphertext, the 1.x refusal, the exported names and the
closed set of distinguishable errors. Size: `dist/index.js` 1238 B gzipped (1.1.0: 942 B).

## [1.1.1]

Tagged on branch `release/1.x`, never published to npm. The owner chose to ship the licence
change as 2.0.1 rather than maintain 1.x. The nodenext types fix it carried is in 2.0.0.

## [1.1.0]

### Changed

- **`encrypt` only accepts 32-byte (AES-256) keys.** Any other length throws
  `Invalid key: expected 32 bytes (AES-256), got N.`. 1.0.0 silently accepted 16- and 24-byte
  keys as AES-128/192, contrary to the AES-256 promise. Keys made by `generateKey()` were
  always 32 bytes and are unaffected.
- **`decrypt` still reads data encrypted under a 16- or 24-byte key by 1.0.0**, so nothing
  stored becomes unreadable. This is deprecated and will be removed in 2.0.0. To migrate,
  decrypt such data and re-encrypt it under a `generateKey()` key.
- Malformed keys get specific errors from both functions: `Invalid key: expected { key: string }.`
  and `Invalid key: not valid base64.`. Ciphertext failures (tampering, truncation, wrong key)
  still share one generic error.
- **Node.js 20+** (`engines`). Node 16 lacks the global Web Crypto `crypto` the library uses,
  so the previous `>=15` claim was never true. 18 and 19 are end-of-life and are no longer
  supported. Checked on Node 20.20.2 and 22.
- Keys are imported as non-extractable for each encrypt/decrypt.
- `typescript` is no longer a peer dependency. It was only ever needed to build the package.

### Removed

- The post-quantum algorithm check that ran on import. It never fired (wrong algorithm names
  and key usages), and a library shouldn't run crypto calls or log on import. Importing the
  module now has no side effects.

### Fixed

- The docs claimed the library was only safe for "non-quantum applications". AES-256-GCM is
  considered quantum-resistant. The risk is in how keys are shared (see the README).

The ciphertext format is unchanged (`base64(IV ‖ ciphertext)`), and every ciphertext written by
1.0.0 still decrypts. Tests pin real 1.0.0 ciphertexts under 32-, 24- and 16-byte keys.
Size: `dist/index.js` 942 B gzipped (1.0.0: 940 B).

## [1.0.0]

- Initial release: `generateKey`, `encrypt`, `decrypt` with AES-256-GCM and a fresh 12-byte IV
  per message.

[Unreleased]: https://github.com/tonioloewald/tosijs-encrypt/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/tonioloewald/tosijs-encrypt/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/tonioloewald/tosijs-encrypt/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/tonioloewald/tosijs-encrypt/compare/v1.1.0...v2.0.0
[1.1.1]: https://github.com/tonioloewald/tosijs-encrypt/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/tonioloewald/tosijs-encrypt/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/tonioloewald/tosijs-encrypt/releases/tag/v1.0.0
