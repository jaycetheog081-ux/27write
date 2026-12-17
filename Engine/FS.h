// language: C, file: FS.h, target: iOS 17+, clang
#ifndef GTR_FS_H
#define GTR_FS_H

#include <stdbool.h>
#include <stddef.h>

/* Filesystem reach, probed — not assumed.
 *   0 = app sandbox only
 *   1 = can read outside the container (sandbox escape or root)
 *   2 = root (getuid()==0) and/or a kernel rw primitive is installed   */
int gtr_fs_level(void);

/* Short human string for the level, e.g. "sandbox only". */
const char *gtr_fs_level_text(void);

/* Set when a kernel read/write primitive becomes live (called by chain). */
void gtr_fs_note_krw(bool live);

/* Lists `path`. One entry per line: "d name/" or "- name (1234)". */
int gtr_fs_list(const char *path, char *out, size_t cap);

/* First `cap-1` bytes of a file, non-printables rendered as '.'. */
int gtr_fs_preview(const char *path, char *out, size_t cap);

/* Starting directory for the browser: "/" when level > 0, else Documents. */
const char *gtr_fs_root(void);

/* One-line status for the engine log. */
int gtr_fs_report(char *out, size_t cap);

#endif
