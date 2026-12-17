# Advisory 150141 — iOS 27.3 / iPadOS 27.3 (2026-12-14): usable primitives on ≤ 27.2

Devices: iPhone 11 and later, iPad 9th gen and later. Every entry was live in
**iOS 27.0 – 27.2** (and presumably the 26.x line before 26.6 for the same
fixes). No root causes are published; this is the ranked candidate list.

## Sandbox escape (app → outside the fence)

| CVE | component | description | class |
|---|---|---|---|
| **2026-132466** | FaceTime | Out-of-bounds write, improved bounds checking | strongest: "malicious app may break out of its sandbox", crash-prone and directly app-reachable |
| **2026-132413** | TCC | race condition, additional validation | timing-based sandbox escape |
| 2026-132523 | FrontBoard | authorization issue | sandboxed app reads user data |

## Kernel memory / code exec (app → kernel)

| CVE | component | impact | class |
|---|---|---|---|
| **2026-145426** | AVEVideoEncoder | "write kernel memory" | out-of-bounds write, input validation — direct write, ucred target |
| **2026-132490** | AVEVideoEncoder | corrupt kernel memory | OOB write, bounds checking |
| **2026-132377 / 145423** | IOSurfaceAccelerator | corrupt kernel memory | OOB write, bounds checking |
| **2026-132409** | Kernel | "gain root privileges" | use-after-free — root without needing a write primitive |
| **2026-113923** | Apple Neural Engine | corrupt kernel memory | OOB write |
| 2026-113928 | APFS | corrupt kernel memory | OOB write, input validation |
| 2026-132537 / 145403 | Kernel | corrupt kernel memory | use-after-free |
| 2026-132439 | Kernel | corrupt kernel memory | race condition |
| 2026-132463 / 132460 | Kernel | corrupt kernel memory | double free / integer underflow (remote) |
| 2026-145387 | SMB | corrupt kernel memory | use-after-free (app) |

## Leaks (KASLR / layout)

| CVE | component | impact |
|---|---|---|
| 2026-113927 | IOHIDFamily | leak sensitive kernel state |
| 2026-132416 | Kernel | determine kernel memory layout |
| 2026-132470 / 112411 | Compression | disclose kernel memory |
| 2026-132508 | Logging | read kernel memory (race) |
| 2026-132557 | SMB | read kernel memory (integer overflow) |

## Post-exploitation helpers (only matter after krw)

| CVE | component | what it gives once you have read/write |
|---|---|---|
| **2026-113926** | Kernel | bypass Pointer Authentication with arbitrary kernel r/w |
| **2026-132369** | AMFI | elevate privileges (logic issue) — AMFI bypass |
| 2026-145402 / 145396 | Secure Exclaves | bypass kernel memory protections after kernel code exec |
| 2026-145421 | Secure Exclaves | elevate privileges |
| 2026-145401 | BackBoardServices | log keystrokes incl. secure input |

## What can actually be built from this

The chain shape is the same one `27write` already carries; what the advisory
adds is a ranking:

```text
sandbox escape (FaceTime 132466 | TCC 132413)      ← only if the kernel path needs it
kernel primitive (145426 write | 132409 root | 132490 / 132377 OOB)
leak first (113927 IOHID | 132416 Kernel | 132470 Compression)
post-27.2 hardening: 113926 (PAC) + 132369 (AMFI) fall out of the same bugs
```

Everything is "an app may be able to…" except the remote/ USB entries, so no
sandbox escape is required to reach the kernel: the app is the attacker
context. What is missing for every row is the same unnamed thing — function,
input, size. Building means: diff 27.2 → 27.3 kernelcache/frameworks, recover
the clamp, then fill `sweep_once()`.
