/* Sim.h — a kernel address space you can run krw against today.
 *
 * This is not a claim that the CVE is exploited. It is the other half: proof
 * that the moment a trigger exists, everything above it works. The simulator
 * lays out a fake kernel image at a real-looking arm64e base, with a real
 * allproc list and a ucred holding uid 501, and hands out a krw vtable over
 * that memory. `sim_selftest()` walks it, patches the credential, and checks
 * the result.
 */
#ifndef SIM_H
#define SIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Chain.h"

#define SIM_BASE 0xfffffff007004000ULL
#define SIM_SIZE 0x1000000UL          /* 16 MB */

/* Layout offsets, mirrored in the offsets table used by selftest. */
#define SIM_KTEXT_OFF     0x0
#define SIM_CS_OFF        0x2000
#define SIM_ALLPROC_OFF   0x4000
#define SIM_PROC_OFF      0x8000
#define SIM_UCRED_OFF     0x9000
#define SIM_LEAK_OFF      0xC000

struct krw *sim_krw(void);     /* vtable over the fake image, or NULL */
void        sim_release(void);

/* Builds the image, then exercises ktext_base → root_creds → amfi_patch.
 * Returns 0 when every assertion holds. */
int sim_selftest(void);

#endif
