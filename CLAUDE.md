# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

Use Bun for everything (not node/npm/npx/jest/vitest/esbuild — see `.cursor/rules/`).

- `bun install` — install deps (`bun run latest` does a clean reinstall)
- `bun test` — run all tests
- `bun test src/encrypt.test.ts` / `bun test -t "pattern"` — run one file / tests matching a name
- `node bin/smoke.mjs` — after a build, runs `dist/` under plain Node (the one deliberate exception to Bun-only; CI runs it on Node 22 and 24)
- `bun run typecheck:consumer` — after a build, type-checks `dist/*.d.ts` as a `moduleResolution: "nodenext"` consumer would (`test/nodenext/`). Relative specifiers in `index.ts` need a `.js` extension for this, or emitted types break for those consumers (GitHub #1)
- `bun run typecheck` — `tsc --noEmit` (TypeScript 7, strict incl. `noUncheckedIndexedAccess`; `lib` includes `DOM` for Web Crypto/`atob`/`TextEncoder`, `types: ["bun"]` for tests)
- `bun run build` — wipes `dist/`, bundles `index.ts` with `bun build`, emits `.d.ts` via `tsc -p tsconfig.build.json`, then prints the gzipped size delta against `dist-sizes.json` (`bin/sizes.ts`; re-record with `bun bin/sizes.ts --record` when cutting a tag)

`prepublishOnly` runs the tests and the build. There is no linter configured. `dist/` is gitignored (built in CI from the tag).

## Architecture

Tiny zero-dependency library (published as `tosijs-encrypt`) wrapping the Web Crypto API. `index.ts` just re-exports `src/encrypt.ts`, which holds all code; tests live alongside in `src/encrypt.test.ts` using `bun:test`.

Public API: `generateKey()`, `encrypt(plaintext, key)`, `decrypt(ciphertext, key)`, `encryptBytes(data, key)`, `decryptBytes(data, key)`, and the `EncryptionKey` interface (`{ key: string }`, base64 raw AES key). `CryptoKey` is a deprecated alias kept for backward compatibility — don't remove it without a major version bump.

Key design points:
- **AES-256-GCM** with a fresh random 12-byte IV per call. `encryptBytes` returns `"TJSE" ‖ version ‖ IV ‖ ciphertext+tag`, format version 1 since 2.0.0; `encrypt` returns exactly its base64, over the string's UTF-8. That equivalence is a promise to consumers (stored values change encoding without re-encryption; one format to version), so the string functions are built on the byte ones' internals (`seal`/`open`) and tests cross the two APIs. The 5-byte header is passed as AES-GCM `additionalData`, so it is authenticated. A new algorithm or layout gets a new version byte; never change what version 1 means. 1.x's unversioned `base64(IV ‖ ciphertext)` is version 0, which 2.x deliberately refuses (owner decision, board #3615).
- Keys are stored as plain serializable objects (base64 strings) and re-imported via `crypto.subtle.importKey` on every call — no `CryptoKey` objects are cached.
- Keys must decode to exactly 32 bytes (AES-256): `importKey` would otherwise silently accept 16/24-byte keys as AES-128/192. Errors come in these kinds: `Invalid key: …` for key problems, `Invalid data: …` for the wrong kind of argument (a byte function given anything but a `Uint8Array`, brand-checked through `%TypedArray%`'s toStringTag getter so it works across realms; a detached buffer; a string function given bytes), `Unsupported format: …` when the header is missing or names another version (public structure, so naming it leaks nothing), and one generic message for everything else (tampering, truncation and a wrong key are deliberately indistinguishable). Steps outside the `try` blocks let engine errors through (a `RangeError` for an oversized string); that's only allowed for work before any crypto on public input, or after authentication. Anything touching unauthenticated content goes inside a `try` (the closed-error test says so).
- Imported keys are non-extractable; only `generateKey` creates an exportable one, to hand back as base64.
- Importing the module has no side effects (a test enforces it).
- Byte results are `Uint8Array<ArrayBuffer>` in exactly-sized buffers (IndexedDB stores a view's whole buffer); views of shared or resizable buffers are copied with `new Uint8Array(view)` (not `slice()`, which shares memory on a Buffer) because Web Crypto refuses them. Web Crypto reads input only after the key-import `await`, so `open()` authenticates the `HEADER` constant rather than the caller's bytes, and `seal()` checks the ciphertext length to catch a buffer detached meanwhile. The types need TypeScript 5.7+ (CI runs a 5.7 consumer). `test/nodenext/consumer.mts` pins the return type by passing results to `Blob` and `crypto.subtle`.
- Tests decrypt a fixed ciphertext written by 2.0.0 (pinning format version 1), check the header is bound as associated data, and assert a real 1.0.0 ciphertext gets the `Unsupported format` error. They also execute the README Usage example and assert zero dependencies.
- Must run in secure contexts (HTTPS) in browsers; Node 22+ or Bun on the server. CI (`.github/workflows/ci.yml`) runs the gate and smoke-tests `dist/` on Node 22 and 24.

## Production consumer: Snowfox

Snowfox uses this library in production to encrypt clients' cached data in IndexedDB. Datasets are huge, so caching is aggressive. Each key is generated as needed (`generateKey()`), stored only in the cloud, never persisted on the device, and fetched only after the user authenticates. So:
- Any change to key handling or the ciphertext format must keep existing caches readable, or degrade cleanly. For a cache, a failed decrypt can be treated as a miss and refetched, which is why format changes are low-risk there (2.0.0 relied on this), but say so in the CHANGELOG.
- Owner, 2026-12-05 (not confirmed against the code): Snowfox probably treats *any* `decrypt` rejection as a cache miss, so 2.0's `Unsupported format` needs no handler change. Confirm before Snowfox moves to 2.x, and keep 1.x and 2.x clients off a shared store during the switch (README "Mixed versions"). Also ask (don't look) before Snowfox takes 2.1: its types need TypeScript 5.7+ or `skipLibCheck`, and `encrypt` can now reject with an engine `RangeError` or `TypeError`, which only matters if Snowfox matches error messages.
- Throughput matters (large payloads): keep encrypt/decrypt linear, and don't add per-call work beyond the key import.
- The key only ever travels over TLS. For this flow the post-quantum exposure is the TLS key exchange, not this library. Hybrid key sharing (#3617) is for consumers that wrap keys or pass them between parties.
- Dependencies: zero is the default. `@noble/post-quantum` for hybrid key sharing (board #3617) is an owner-approved exception, to be removed when native X-Wing is available everywhere.

## Ecosystem practices

This repo follows the shared practices in `../tosijs-coding-practices` (start at its `README.md`; check `practices/rollouts.md` for standing rollouts).

- Work is tracked on the virta board (`virta brief`, `virta ls "project:tosijs-encrypt"`; https://virta.tosijs.net/host/#?virta.scope=tosijs-encrypt), not in a TODO.md.
- Review reports live in `reviews/` (repo root). Run `/pre-release-review` before tagging.
- Every release gets a `CHANGELOG.md` entry; `llms.txt` (hand-authored) changes whenever the API does.
- Publishing goes through the shared OIDC workflow (`.github/workflows/publish.yml`, an unchanged copy of the practices template; don't edit it locally). Run `bun ../tosijs-coding-practices/tools/release-doctor.ts` before any release.
- Licence: code Apache-2.0, content CC0 (`LICENSE`, `LICENSE-CONTENT`; practices/licensing.md). 1.0.0, 1.1.0 and 2.0.0 shipped MIT.
- Not applicable: Prettier never touches markdown — this repo has no Prettier config or dependency.
- Not applicable: hand features and fixes over as a test checklist — a library with no doc site, dev server or page a person can open. Hand changes over as CHANGELOG entries and tests.
