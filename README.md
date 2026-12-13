# 27write

iOS app carrying the **CVE-2026-112507** research engine.

- Advisory: Apple, iOS/iPadOS **< 27.2**, component **Kernel**, CWE-787,
  "An app may be able to cause unexpected system termination or write kernel
  memory", credit Tim Michaud (Aginor.ai).
- The trigger is not public. Apple names no function and no syscall.
- This app therefore ships a harness (length sweep over app-reachable XNU
  entry points + kalloc canary) and the post-write chain, not a working
  one-click jailbreak.

## Build

Local (macOS + Xcode):

```bash
brew install xcodegen
./scripts/build_ipa.sh          # -> 27write.ipa, unsigned
```

CI: `.github/workflows/ipa.yml` builds on `macos-14` and uploads
`27write-ipa` as an artifact. Hosted macOS minutes are not free on a private
repo — the job needs a public repo, a spending limit, or a self-hosted runner.

## Install

Unsigned IPA: sideload on a jailbroken or TrollStore-capable device with the
matching bundle id. `eng_run("info")` shows whether the kernel is in range.

## Modes

| mode | action |
|---|---|
| `info` | kernel release, affected-range verdict, offsets state |
| `probe` | drives each surface once, logs return codes |
| `canary` | sweeps surfaces × lengths against 32 pipe canaries |
| `chain` | ktext/creds/AMFI with the installed krw primitive |

The trigger slot is `sweep_once()` in `Engine/Engine.c`. Everything else —
version gate, canary, offsets, chain — is complete and testable.
