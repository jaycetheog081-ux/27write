// language: C, file: FS.c, target: iOS 17+, clang
// Filesystem reach for the file browser: probe what the process can really
// open, never claim more. Browsing only widens when the probe says so.

#include "FS.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_krw_live;

void gtr_fs_note_krw(bool live) { g_krw_live = live ? 1 : 0; }

static bool can_read(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    close(fd);
    return true;
}

int gtr_fs_level(void) {
    if (getuid() == 0) return 2;
    /* paths outside the app container that only an escaped/root process sees */
    if (can_read("/private/var/mobile/Library/Preferences") ||
        can_read("/var/mobile/Library/Preferences") ||
        can_read("/etc/passwd") ||
        can_read("/private/etc/passwd"))
        return 1;
    /* a krw primitive alone does not widen filesystem reach; only the
       probe above (or root) does. g_krw_live is informational only. */
    return 0;
}

const char *gtr_fs_level_text(void) {
    switch (gtr_fs_level()) {
    case 2: return "root";
    case 1: return "outside container";
    default: return "sandbox only";
    }
}

static const char *home_docs(void) {
    static char buf[1024];
    const char *home = getenv("HOME");
    if (!home) home = "/var/mobile";          /* unlikely inside sandbox */
    snprintf(buf, sizeof buf, "%s/Documents", home);
    if (access(buf, R_OK) == 0) return buf;
    /* sandboxed apps get $HOME pointed at the container; fall back to cwd */
    if (getcwd(buf, sizeof buf)) return buf;
    return "/";
}

const char *gtr_fs_root(void) {
    return gtr_fs_level() > 0 ? "/" : home_docs();
}

int gtr_fs_list(const char *path, char *out, size_t cap) {
    if (!path || !out || cap == 0) return -1;
    out[0] = '\0';
    DIR *d = opendir(path);
    if (!d) {
        snprintf(out, cap, "cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    size_t len = 0;
    struct dirent *e;
    int count = 0;
    while ((e = readdir(d)) && len + 128 < cap) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char full[1024];
        snprintf(full, sizeof full, "%s/%s", path, e->d_name);
        struct stat st;
        if (stat(full, &st) != 0) continue;
        int n;
        if (S_ISDIR(st.st_mode))
            n = snprintf(out + len, cap - len, "d %s/\n", e->d_name);
        else if (S_ISLNK(st.st_mode))
            n = snprintf(out + len, cap - len, "l %s\n", e->d_name);
        else
            n = snprintf(out + len, cap - len, "- %s (%lld)\n",
                         e->d_name, (long long)st.st_size);
        if (n < 0) break;
        len += (size_t)n;
        count++;
    }
    closedir(d);
    if (count == 0) snprintf(out, cap, "(empty or not readable)\n");
    return count;
}

int gtr_fs_preview(const char *path, char *out, size_t cap) {
    if (!path || !out || cap < 2) return -1;
    out[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(out, cap, "cannot open: %s", strerror(errno));
        return -1;
    }
    unsigned char buf[1024];
    size_t want = cap - 1;
    if (want > sizeof buf) want = sizeof buf;
    ssize_t n = read(fd, buf, want);
    close(fd);
    if (n < 0) {
        snprintf(out, cap, "read failed: %s", strerror(errno));
        return -1;
    }
    for (ssize_t i = 0; i < n; i++) {
        unsigned char c = buf[i];
        out[i] = (c == '\n' || c == '\t' || (c >= 32 && c < 127)) ? (char)c : '.';
    }
    out[n] = '\0';
    return (int)n;
}

int gtr_fs_report(char *out, size_t cap) {
    const char *text = gtr_fs_level_text();
    int n = snprintf(out, cap,
                     "fs: %s (uid %u, krw %s) root=%s\n",
                     text, (unsigned)getuid(), g_krw_live ? "live" : "none",
                     gtr_fs_root());
    return n;
}
