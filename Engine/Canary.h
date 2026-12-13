#ifndef CANARY_H
#define CANARY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

uint8_t canary_expected(size_t off, uint8_t seed);
void    canary_fill(uint8_t *buf, size_t n, uint8_t seed);
bool    canary_verify(const uint8_t *buf, size_t n, uint8_t seed, size_t *first_bad);

#define CANARY_MAX 64

struct canary_pool {
    struct canary_slot { int rd, wr; uint8_t seed; int live; } slots[CANARY_MAX];
    size_t count, len;
};

int  canary_open(struct canary_pool *p, size_t count, size_t len);
void canary_close(struct canary_pool *p);
int  canary_check(struct canary_pool *p);

#endif
