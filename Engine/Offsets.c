/* Offsets.c — flat JSON loader + affected-range gate for CVE-2026-112507. */
#include "Offsets.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int find_num(const char *json, const char *key, uint64_t *out) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p = strchr(p + strlen(pat), ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p == '"') p++;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 0);
    if (end == p) return -1;
    *out = (uint64_t)v;
    return 0;
}

int offsets_parse(const char *json, struct offsets *out) {
    if (!json || !out) return -1;
    memset(out, 0, sizeof *out);
    struct { const char *key; uint64_t *dst; int required; } f[] = {
        { "allproc",    &out->allproc,    1 },
        { "cs_enforce", &out->cs_enforce, 1 },
        { "proc_pid",   &out->proc_pid,   1 },
        { "proc_ucred", &out->proc_ucred, 1 },
        { "ucred_uid",  &out->ucred_uid,  1 },
    };
    for (size_t i = 0; i < sizeof f / sizeof f[0]; i++)
        if (find_num(json, f[i].key, f[i].dst) != 0 && f[i].required) return -1;
    return 0;
}

int offsets_load(const char *path, struct offsets *out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long n = ftell(f);
    if (n <= 0 || n > (1 << 20)) { fclose(f); return -1; }
    rewind(f);
    char *buf = malloc((size_t)n + 1);
    if (!buf) { fclose(f); return -1; }
    size_t rd = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[rd] = '\0';
    int rc = offsets_parse(buf, out);
    free(buf);
    return rc;
}

/* CVE-2026-112507 fixed in iOS/iPadOS 27.2; every earlier 27.x is affected. */
bool os_is_vulnerable(int maj, int min, int patch) {
    (void)patch;
    if (maj < 27) return false;   /* not enumerated by Apple */
    if (maj == 27) return min < 2;
    return false;
}
