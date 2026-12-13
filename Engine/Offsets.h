#ifndef OFFSETS_H
#define OFFSETS_H

#include <stdbool.h>
#include <stdint.h>

#include "Chain.h"

int  offsets_parse(const char *json, struct offsets *out);
int  offsets_load(const char *path, struct offsets *out);

/* Affected-range gate: iOS/iPadOS < 27.2 for CVE-2026-112507. */
bool os_is_vulnerable(int maj, int min, int patch);

#endif
