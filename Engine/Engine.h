/* Engine.h — the C surface Swift sees. */
#ifndef ENGINE_H
#define ENGINE_H

/* Loads the offsets JSON from the app bundle. Safe to call once at launch. */
void eng_init(const char *offsets_path);

/* mode: "info" | "probe" | "canary" | "chain" | "version" */
int eng_run(const char *mode);

/* NUL-terminated log buffer, valid until the next eng_run. */
const char *eng_log(void);

#endif
