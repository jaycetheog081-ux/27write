/* Canary.c — heap adjacency detector. Pipe ring buffers are kalloc'ed, so an
 * OOB write that lands next door is visible on read-back. */
#include "Canary.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

uint8_t canary_expected(size_t off, uint8_t seed) {
    return (uint8_t)(seed + (uint8_t)(off * 151u));
}

void canary_fill(uint8_t *buf, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) buf[i] = canary_expected(i, seed);
}

bool canary_verify(const uint8_t *buf, size_t n, uint8_t seed, size_t *first_bad) {
    for (size_t i = 0; i < n; i++) {
        if (buf[i] != canary_expected(i, seed)) {
            if (first_bad) *first_bad = i;
            return false;
        }
    }
    return true;
}

static int write_all(int fd, const uint8_t *b, size_t n) {
    size_t o = 0;
    while (o < n) {
        ssize_t w = write(fd, b + o, n - o);
        if (w <= 0) return -1;
        o += (size_t)w;
    }
    return 0;
}

static int read_all(int fd, uint8_t *b, size_t n) {
    size_t o = 0;
    while (o < n) {
        ssize_t r = read(fd, b + o, n - o);
        if (r <= 0) return -1;
        o += (size_t)r;
    }
    return 0;
}

int canary_open(struct canary_pool *p, size_t count, size_t len) {
    if (!p || count == 0 || count > CANARY_MAX || len == 0) return -1;
    memset(p, 0, sizeof *p);
    p->count = count;
    p->len = len;
    uint8_t *fill = malloc(len);
    if (!fill) return -1;
    for (size_t i = 0; i < count; i++) {
        int fds[2];
        if (pipe(fds) != 0) { free(fill); canary_close(p); return -1; }
        uint8_t seed = (uint8_t)(0x31 + i);
        canary_fill(fill, len, seed);
        if (write_all(fds[1], fill, len) != 0) {
            close(fds[0]); close(fds[1]); free(fill); canary_close(p);
            return -1;
        }
        p->slots[i].rd = fds[0];
        p->slots[i].wr = fds[1];
        p->slots[i].seed = seed;
        p->slots[i].live = 1;
    }
    free(fill);
    return 0;
}

void canary_close(struct canary_pool *p) {
    if (!p) return;
    for (size_t i = 0; i < p->count; i++) {
        if (!p->slots[i].live) continue;
        close(p->slots[i].rd);
        close(p->slots[i].wr);
        p->slots[i].live = 0;
    }
    p->count = p->len = 0;
}

int canary_check(struct canary_pool *p) {
    if (!p) return -1;
    uint8_t *buf = malloc(p->len);
    if (!buf) return -1;
    int hit = -1;
    for (size_t i = 0; i < p->count; i++) {
        if (!p->slots[i].live) continue;
        if (read_all(p->slots[i].rd, buf, p->len) != 0) continue;
        size_t bad = 0;
        if (!canary_verify(buf, p->len, p->slots[i].seed, &bad) && hit < 0)
            hit = (int)i;
        (void)write_all(p->slots[i].wr, buf, p->len);
    }
    free(buf);
    return hit;
}
