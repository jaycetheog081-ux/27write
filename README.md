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

## Tweaks

Drop a `.js` file into `Documents/tweaks` (Files app, since
`UIFileSharingEnabled` is on) and run it from the Tweaks screen. The host is
JavaScriptCore; WebAssembly runs on a vendored **wasm3** interpreter because a
third-party iOS app has no JIT, so JSC's own WASM tier is unavailable.

```js
log("hello");                       // console
engine.run("canary");               // "info" | "probe" | "canary" | "chain"
engine.log();                       // engine output as a string
kernel.base();                      // "0x..." or null until a primitive is installed
kernel.read(addr, len);             // array of bytes (empty without a primitive)
kernel.write(addr, bytes);          // bool
offsets.get("ucred_uid");           // per-build number or null
var h = wasm.load([0x00,0x61,...]); // module handle, -1 when wasm3 is absent
wasm.call(h, "add", 20, 22);        // i32 in, i32 out
tweaks.list(); tweaks.run("x.js");
```

Bundled samples: `hello.js`, `canary.js`, `wasm-add.js` (a 41-byte module
that computes 42 — proof the interpreter path is live end to end).

## krw: what works today

Two bindings ship and both are live now.

**1. Simulated kernel — provable, no bug required.** `Engine/Sim.c` maps a
16 MB fake kernel at `0xfffffff007004000`, puts the Mach-O magic at ktext, an
`allproc` list, and a `ucred` with uid 501. Then it runs the real chain:
`ktext_base` → `root_creds` → `amfi_patch`. CI executes this on Linux:

```text
sim: kbase=0xfffffff007004000 cred=0xfffffff00700d000 uid=0 amfi=1
krw path: OK
```

The app's **Sim** button runs the same path on device and, because a primitive
is installed, the JS `kernel.read/write/base/probe` object becomes usable —
`tweaks/sim.js` reads the magic back through it.

**2. External binding — a jailbreak or a finished trigger.** Four lines turn
any existing kernel read/write into this app's primitive:

```c
eng_install_external(my_kread64, my_kwrite64);
```

Everything above that line — chain, AMFI, offsets, the JS kernel object —
starts working unchanged.

What is still missing is exactly one function: a *repeatable* write through
CVE-2026-112507 or -65350. That is the diff, not the plumbing.

## Primitive (kernel read/write)

`Engine/Krw.c` is the conversion layer: OOB write → arbitrary kernel access.

```text
krw_spray(32, 0x4000)     create pipe rings, filled, non-blocking reads
krw_bind_oob(fn, ctx)     ← the only missing piece: a repeatable OOB
krw_probe(kbase, 0xfeedfacf)   plant buffer=kbase, find which pipe serves it
krw_read / krw_write      re-arms per call, then read(2)/write(2)
```

Why pipes survive iOS 27: a pipe's ring is a plain **kalloc data buffer**, not a
`kalloc_type` object, so it sits in the generic size-class zones. `zone_require`
validates typed objects at free time; a corrupted pipe is only reached through
`read(2)`/`write(2)`, which trust the descriptor's `buffer` pointer. No PAC
work is needed — these are data fields, not signed code pointers.

What is **not** here: the trigger. `krw_probe` returns false and `kernel.read`
returns an empty array until `krw_bind_oob` is given a working write. That is
deliberate — the app reports capability, not hope.

If the vulnerable allocation turns out to be a `kalloc_type` object rather than
a kalloc data buffer, adjacency needs a same-type spray instead; the diff
decides which, and only `krw_spray` changes.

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
