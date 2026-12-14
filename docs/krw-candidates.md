# CVE-2026-112507 — from OOB write to kernel read/write

Apple's entry: component **Kernel**, **CWE-787**, "an app may be able to cause
unexpected system termination or **write kernel memory**", fixed in 27.2.
No function, no syscall, no size, no caller.

An OOB write is not a read/write primitive by itself. It becomes one only when
four conditions line up. Everything below is about manufacturing those four.

## The four conditions

1. **Repeatability.** The bug must fire more than once. A one-shot write gives
   one corruption, so the target must be a "write once, gain everything" field
   (a `ucred`), not a pointer you must reload.
2. **Controlled content.** At least a few aligned words you choose, not a fixed
   pattern.
3. **Same-zone victim.** The victim must live in the same allocator bucket as
   the overflowing object — see the kalloc_type note below.
4. **Observation channel.** Userspace must be able to read or otherwise notice
   the victim's state (pipe read, recv, sysctl output, return code).

Miss (4) and you have an exploit that silently corrupts memory, which is a
panic generator.

## The allocator question decides everything

Run the sweep, then read the panic. XNU tells you exactly what you hit:

- `zone_require failed` / `zone_id_require` → you hit a **typed** object, and
  the panic names the zone (`kalloc_type_<name>`).
- No zone mention, `kalloc.<size>` in the trace → you hit a **data buffer**,
  which is the easy world.

`kalloc_type` assigns zones by size class *and* a hash of the declared type
into a small number of buckets, so two different types can still share a
bucket, but you do not control which. If the panic names a type, the spray in
`krw_spray` must be replaced by a spray of that exact type.

## Candidate victims, ranked for iOS 27 from an app

| # | victim | zone | write | buys | difficulty |
|---|---|---|---|---|---|
| 1 | `struct ucred` — `cr_uid`, `cr_ruid`, `cr_svgid` | typed, `ucred` | 6× u32 | **root directly**, no krw | low if adjacent; grooming is the work |
| 2 | pipe ring buffer — `buffer`, `size`, `cnt`, `rpos`, `wpos` | kalloc data | 1 descriptor | **arbitrary r/w** via `read(2)`/`write(2)` | low, implemented in `Engine/Krw.c` |
| 3 | `struct socket` / `mbuf` length fields | typed `socket`, mbuf zones | 1–2 words | OOB read → **kASLR leak** | medium (mbufs are not kalloc) |
| 4 | `ipc_port` — `ip_kobject`, `ip_bits`, `ip_references` | typed `ipc.port` | 2–3 words | canonical port-replacement r/w | **high** on 27: homology checks, `zone_require` on lookup |
| 5 | `struct knote` / `kevent` udata | typed | 1 pointer | leak + logic corruption | medium |
| 6 | `struct task` → `bsd_info` / `proc` → `p_ucred` | typed | 1 pointer | root once you control the target | medium-high (needs a controlled kernel allocation) |
| 7 | `IOSurface` metadata | typed, many types | fields | user-visible OOB read | medium |
| 8 | POSIX `sem`/`shm` structs | typed | fields | narrow, mostly DoS | low value |

Two paths matter in practice:

### Path A — data buffer (items 2 + 3)

`kalloc.<size>` overflow into a pipe ring is the shortest route to full
kernel r/w, and `Engine/Krw.c` already implements the entire conversion:
plant `buffer=target, size=cnt=n, rpos=wpos=0`, then `read(2)`/`write(2)`.

The catch is the **leak**. `krw_probe` needs a known address with known
content (the Mach-O magic at kbase). So the order is:

1. OOB write into an adjacent object whose length field userspace can read
   back — an mbuf chain length, a socket buffer count, a `proc_pidinfo`
   result size. Corrupt it upward, call the getter, receive more bytes than
   the object holds → kernel pointers in the returned buffer → kbase.
2. Then arm the pipes and you have clean r/w.

Without step 1 you can still *write* to a guessed address, but a wrong guess
is an unmapped store and an instant panic. Leak first.

### Path B — typed victim (item 1)

If the panic names a type, aim at `ucred`. No read primitive is needed: six
`u32` writes over `cr_uid`…`cr_svgid` is root, and `setuid(0)` confirms it.
The whole difficulty moves into grooming our own `ucred` next to the
overflow — spawn process/thread churn with a distinctive credential state,
spray, and check `getuid()` after each attempt.

That is the lowest total effort **if and only if** the adjacency lands. It
also explains why the advisory says "write kernel memory" and not "execute
code": a single controlled write into a credential is enough for an app to
become root, and that is the minimum bar Apple describes.

## What I would actually try, in order

1. Diff `27.1 → 27.2`, find the clamp, instrument `sweep_once()`. Until the
   trigger exists none of the above can be tested, and every table entry above
   is a hypothesis, not a result.
2. Fire it once with a recognisable pattern and read the panic. The zone name
   collapses the table to one row.
3. If data buffer → build the leak (item 3) → arm pipes (item 2).
4. If typed → spray `ucred` and go straight for root; take r/w afterwards via
   `proc`/`task` only if you need to keep it.

## Honest limits

- `kalloc_type` + `zone_require` mean cross-type adjacency is a lottery, not a
  technique. Same-type sprays are the reliable answer and change per build.
- `ipc_port` replacement is no longer the first choice on 26/27; treat it as a
  fallback if pipe and ucred both fail.
- PAC is irrelevant to every candidate here: they are data fields, not signed
  code pointers. PPL is irrelevant too — it guards page tables, and none of
  these paths touch them.
- If the trigger turns out to be one-shot, only Path B is viable, because a
  pipe descriptor must be re-planted for each access.
