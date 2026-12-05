# After-action reports

Newest first. Facts, not analysis (practices/releasing.md step 10).

## 2.0.0 — 2026-12-05

- Went well: the 1.x-to-2.0 migration recipe was run against 1.1.0 from npm before it went into the README. The review's three verified minors were fixed before the tag without a re-review. Approval landed inside the window: stage plus verify took 4 minutes.
- Didn't: GitHub #1 (nodenext types broken in 1.0.0 and 1.1.0) sat unseen for 19 days. It surfaced only through weekly maintenance's onboard step, and publish-smoke had passed it twice (practices #4815).
- Surprised: spreading a typed array into `String.fromCharCode` was 4–5x slower than `apply`. The per-byte base64 encoder had cost 0.5–1.5 s per 50 MB since 1.0.0.
- Friction: skill v14 shipped without `security-surface.ts` (practices #4810). The zsh `$P` flag variable didn't word-split for `virta new`. The review ran five of the nine lenses a major asks for.
- Cycle: none

## 1.1.0 — 2026-10-31

- Went well: the 1.0.0 tag was reconstructed from npm by rebuilding `d1214d6` and diffing the tarball (only export order differed). The review's M1 was cleared by a test that fails with the fix reverted, with no re-review.
- Didn't: approval came after the 60-minute window, so the stage run ended unverified and `verify_only` was needed.
- Surprised: making `decrypt` strict about key length would have stranded 1.0.0 data under caller-supplied AES-128/192 keys. Two lenses caught it independently. `engines >=15` was never true (Node 16 has no global `crypto`).
- Friction: TS 7 dropped automatic `@types` inclusion and refuses file arguments while a tsconfig exists. `virta set #n body=…` no-ops silently (tosijs-virta #3626). The auto-mode classifier blocked the tag push and publish trigger until the owner asked directly.
- Cycle: none
