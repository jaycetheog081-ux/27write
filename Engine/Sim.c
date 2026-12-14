/* Sim.c — fake kernel address space for validating the chain end to end.
 * Pure C: builds and tests on any POSIX host, which is why CI can prove the
 * krw path without a device.
 */
#include "Sim.h"

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "Offsets.h"

static uint8_t *g_mem;
static struct krw g_krw;

static bool in_range(uint64_t addr, size_t n) {
    if (addr < SIM_BASE) return false;
    uint64_t off = addr - SIM_BASE;
    return off + n <= SIM_SIZE;
}

static bool sim_read(void *ctx, uint64_t addr, void *buf, size_t n) {
    (void)ctx;
    if (!g_mem || !in_range(addr, n)) return false;
    memcpy(buf, g_mem + (addr - SIM_BASE), n);
    return true;
}

static bool sim_write(void *ctx, uint64_t addr, const void *buf, size_t n) {
    (void)ctx;
    if (!g_mem || !in_range(addr, n)) return false;
    memcpy(g_mem + (addr - SIM_BASE), buf, n);
    return true;
}

static void put64(uint64_t off, uint64_t v) { memcpy(g_mem + off, &v, 8); }
static void put32(uint64_t off, uint32_t v) { memcpy(g_mem + off, &v, 4); }
static uint32_t get32(uint64_t off) { uint32_t v; memcpy(&v, g_mem + off, 4); return v; }

static int build(void) {
    if (g_mem) return 0;
    g_mem = mmap(NULL, SIM_SIZE, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_mem == MAP_FAILED) { g_mem = NULL; return -1; }
    memset(g_mem, 0, SIM_SIZE);

    put32(SIM_KTEXT_OFF, 0xfeedfacf);          /* Mach-O magic at ktext */
    put64(SIM_ALLPROC_OFF, SIM_BASE + SIM_PROC_OFF);   /* allproc -> proc */
    put64(SIM_PROC_OFF + 0x110, (uint64_t)getpid());
    put64(SIM_UCRED_OFF + 0x00, 0x1234);       /* some fields */
    put64(SIM_UCRED_OFF + 0x20, 501);          /* cr_uid  */
    put64(SIM_UCRED_OFF + 0x28, 501);          /* cr_ruid */
    put64(SIM_LEAK_OFF, SIM_BASE + SIM_KTEXT_OFF);      /* a leaked pointer */
    (void)get32;

    g_krw.read = sim_read;
    g_krw.write = sim_write;
    g_krw.ctx = NULL;
    return 0;
}

struct krw *sim_krw(void) {
    return build() == 0 ? &g_krw : NULL;
}

void sim_release(void) {
    if (!g_mem) return;
    munmap(g_mem, SIM_SIZE);
    g_mem = NULL;
}

int sim_selftest(void) {
    if (build() != 0) { puts("sim: mmap failed"); return 1; }

    const struct offsets o = {
        .allproc = SIM_ALLPROC_OFF,
        .cs_enforce = SIM_CS_OFF,
        .proc_pid = 0x110,
        .proc_ucred = 0x118,
        .ucred_uid = 0x20,
    };

    /* root_creds reads proc_ucred at proc+0x118 — point it at the ucred. */
    put64(SIM_PROC_OFF + 0x118, SIM_BASE + SIM_UCRED_OFF);

    uint64_t leak = 0;
    if (!sim_read(NULL, SIM_BASE + SIM_LEAK_OFF, &leak, sizeof leak)) {
        puts("sim: leak read failed");
        return 1;
    }
    uint64_t base = ktext_base(&g_krw, leak, 0x4000);
    if (base != SIM_BASE) {
        printf("sim: kbase 0x%llx != 0x%llx\n",
               (unsigned long long)base, (unsigned long long)SIM_BASE);
        return 1;
    }

    uint64_t cred = 0;
    if (!root_creds(&g_krw, &o, base, (uint32_t)getpid(), &cred)) {
        puts("sim: creds walk failed");
        return 1;
    }
    for (int i = 0; i < 8; i++) {
        uint32_t v = get32(SIM_UCRED_OFF + 0x20 + (uint64_t)i * 4);
        if (v != 0) {
            printf("sim: uid word %d not zeroed (%u)\n", i, v);
            return 1;
        }
    }

    if (!amfi_patch(&g_krw, &o, base) || g_mem[SIM_CS_OFF] != 1) {
        puts("sim: amfi patch failed");
        return 1;
    }

    printf("sim: kbase=0x%llx cred=0x%llx uid=0 amfi=1\n",
           (unsigned long long)base, (unsigned long long)cred);
    return 0;
}
