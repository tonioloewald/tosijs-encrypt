# After-action reports

Newest first. Facts, not analysis (practices/releasing.md step 10).

## 2.1.0 — 2026-12-05

- Went well: the string functions were rebuilt on the byte ones' internals, so "a string ciphertext is base64 of a byte ciphertext" holds by construction, and tests cross the two. Each review fix was mutation-checked (reverted, seen to fail). Approval and verify landed inside the window.
- Didn't: the first cut copied shared buffers with `slice()`, which shares memory on a Node Buffer (F1). The detached check leaned on a getter that is missing before Safari 17.4. The fresh-eyes docs check caught that, not the review.
- Surprised: Web Crypto reads its input only after our key-import `await`, which opened a header/AAD race (F7) and a fail-open on detached buffers (F2). Node's `btoa` aborts the process on a ~400 MB string instead of throwing; it had done so since 2.0.0.
- Friction: the review ran on main while 2.0.1 waited on an unmerged side branch, so the CHANGELOG it read wasn't the one that shipped. A worktree kept the reviewers' checkout stable. The CHANGELOG size line has no check (practices #4837).
- Cycle: none

## 2.0.1 — 2026-12-05

- Went well: licence-only, cut from the commit before the byte API so the patch carried no feature. The 2.1.0 review's range covered its changes, so it needed no review of its own. It published before 2.1.0 was staged, so `latest` only moved forward.
- Didn't: the 1.1.1 backport was built and tagged, then dropped when the shared workflow would have moved `latest` back to it (practices #4833).
- Surprised: release branches got no CI run, because `ci.yml` triggered only on main. It now runs on `release/**` as well.
- Friction: none beyond the above.
- Cycle: none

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
