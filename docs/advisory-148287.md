# Advisory 148287 → iOS 18.7.9 and below: candidates for sandbox escape + kernel rw

Source: Apple security content of **iOS 18.7.10 / iPadOS 18.7.10** (2026-08-17),
devices **iPhone XS / XS Max / XR / iPad 7** — i.e. everything fixed there was
present in **18.7.9 and below** on those devices. No root causes are
published; the table is the advisory's own impact lines, filtered to the
primitives we need.

## Kernel-side candidates (app → kernel)

| CVE | component | impact as stated | primitive class |
|---|---|---|---|
| **2026-64747** | AVEVideoEncoder | "execute arbitrary code with kernel privileges" | buffer overflow, size validation — strongest single candidate |
| **2026-43724** | Kernel | "write kernel memory" | input sanitization — direct write, ucred target like 112507 |
| 2026-43778 | Kernel | "corrupt kernel memory" | use-after-free |
| 2026-64749 | Kernel | "corrupt kernel memory" | memory handling |
| 2026-39868 | Kernel | "corrupt kernel memory" | input validation |
| 2026-64717 | Kernel | "corrupt kernel memory" | race condition |
| 2026-43810 | Kernel | "corrupt kernel memory" | remote-ish, memory handling |
| 2026-64695 | APFS | "corrupt kernel memory" | needs crafted fs image |

Kernel leaks (KASLR / layout, needed before any write lands safely):

| CVE | component | impact |
|---|---|---|
| 2026-64744 | Kernel | disclose kernel memory (validation) |
| 2026-43722 | Kernel | leak sensitive kernel state (input sanitization) |
| 2026-43754 | Kernel | leak sensitive kernel state (redaction) |
| 2026-64709 | Kernel | disclose kernel memory |
| 2026-64760 | IOSurfaceAccelerator | leak sensitive kernel state |
| 2026-39877 | IOSkywalkFamily | disclose kernel memory |

## Sandbox-side candidates (app → outside sandbox / root)

| CVE | component | impact | note |
|---|---|---|---|
| 2026-28973 | libc | break out of sandbox | integer overflow |
| 2026-64740 | Game Center | break out of sandbox | directory path parsing |
| 2026-64738 | Maps | break out of sandbox | permissions |
| 2026-43821 | WebKit Process Model | read files outside sandbox | access issue |
| 2026-43723 | MediaRemote | gain root privileges | path handling |
| 2026-43725 / 43701 | WebKit | restricted content outside sandbox | website vector |

## Reading of it

- A **sandbox escape is not a prerequisite** for this chain: the kernel-side
  entries are all phrased "an app may be able to…", so an app reaches the bug
  directly. Sandbox escape matters only if the chosen kernel path is gated
  behind another service, or for a post-exploitation stage.
- The natural pairing:
  1. **2026-64747 (AVEVideoEncoder)** for the primitive — kernel code exec
     from app, reached through VideoToolbox encoder configuration.
  2. **2026-64744 / 2026-64760** for the leak before any write.
  3. Fallback **2026-43724** if a single controlled kernel write is enough for
     `ucred` (same shape as CVE-2026-112507).
  4. Sandbox escape only if the chosen path needs it: **2026-28973** (libc)
     or **2026-64740** (Game Center).
- None of these is exploitable from the advisory text alone. What is missing
  is the same one thing for every entry: the function, the input, the size.

## What the next step is

Same pipeline as `docs/real-kernel.md`: diff **18.7.9 → 18.7.10** (and
cross-check the same fixes in 26.5 → 26.6) on the kernelcache.
`tools/kdiff.py` lists moved/added symbols; KDK for 18.7.10 gives names for
the AVEVideoEncoder and XNU deltas. `sweep_once()` in `Engine/Engine.c` is
where the recovered trigger is wired once it's named.
