/* Tweak.c — JavaScriptCore host with an optional wasm3 interpreter.
 *
 * JSC is the system JS engine; on iOS third-party apps run it without JIT,
 * which also disables WebAssembly. wasm3 is a pure interpreter, so it is the
 * WASM half — vendored by scripts/fetch_deps.sh and compiled in when present.
 */
#include "Tweak.h"

#if defined(__APPLE__)

#include <JavaScriptCore/JavaScriptCore.h>
#include <dirent.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Engine.h"
#include "Chain.h"

#if __has_include("wasm3.h")
#include "wasm3.h"
#include "m3_env.h"
#define HAVE_WASM3 1
#else
#define HAVE_WASM3 0
#endif

extern struct krw *eng_krw(void);
extern uint64_t eng_kbase(void);
extern int eng_offsets_get(const char *key, uint64_t *out);
extern int eng_krw_probe(uint64_t addr, uint64_t expect);
extern void eng_set_leak(uint64_t leak);

#define LOG_CAP (1 << 16)
static char g_tlog[LOG_CAP];
static size_t g_tlen;

static void tlog(const char *fmt, ...) {
    va_list ap;
    if (g_tlen >= LOG_CAP - 2) return;
    va_start(ap, fmt);
    int n = vsnprintf(g_tlog + g_tlen, LOG_CAP - g_tlen, fmt, ap);
    va_end(ap);
    if (n > 0) g_tlen += (size_t)n;
    if (g_tlen < LOG_CAP - 1) { g_tlog[g_tlen++] = '\n'; g_tlog[g_tlen] = '\0'; }
}

const char *tweak_log(void) { return g_tlog; }

struct tweak_ctx {
    JSGlobalContextRef js;
    char dir[512];
#if HAVE_WASM3
    struct { IM3Runtime rt; } mods[8];
    int nmods;
    IM3Environment env;
#endif
};

static struct tweak_ctx g_tw;
static int g_ready;

/* ------------------------------------------------------------- helpers */
static JSValueRef str_val(JSContextRef c, const char *s) {
    JSStringRef js = JSStringCreateWithUTF8CString(s);
    JSValueRef v = JSValueMakeString(c, js);
    JSStringRelease(js);
    return v;
}

static void to_utf8(JSContextRef c, JSValueRef v, char *out, size_t n) {
    out[0] = '\0';
    JSStringRef s = JSValueToStringCopy(c, v, NULL);
    if (!s) return;
    JSStringGetUTF8CString(s, out, n);
    JSStringRelease(s);
}

static uint64_t parse_u64(JSContextRef c, JSValueRef v) {
    if (JSValueIsNumber(c, v)) return (uint64_t)JSValueToNumber(c, v, NULL);
    char buf[64];
    to_utf8(c, v, buf, sizeof buf);
    return strtoull(buf, NULL, 0);
}

static void set_fn(JSGlobalContextRef js, JSObjectRef obj, const char *name,
                   JSObjectCallAsFunctionCallback cb) {
    JSStringRef n = JSStringCreateWithUTF8CString(name);
    JSObjectRef f = JSObjectMakeFunctionWithCallback(js, n, cb);
    JSObjectSetProperty(js, obj, n, f, kJSPropertyAttributeNone, NULL);
    JSStringRelease(n);
}

static void set_num(JSGlobalContextRef js, JSObjectRef obj, const char *name, double v) {
    JSStringRef n = JSStringCreateWithUTF8CString(name);
    JSObjectSetProperty(js, obj, n, JSValueMakeNumber(js, v),
                        kJSPropertyAttributeNone, NULL);
    JSStringRelease(n);
}

/* ------------------------------------------------------------------ log */
static JSValueRef js_log(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                         size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    char line[1024];
    size_t used = 0;
    line[0] = '\0';
    for (size_t i = 0; i < argc; i++) {
        char tmp[256];
        to_utf8(c, argv[i], tmp, sizeof tmp);
        int n = snprintf(line + used, sizeof line - used, "%s%s",
                         i ? " " : "", tmp);
        if (n < 0) break;
        used += (size_t)n;
        if (used >= sizeof line - 1) break;
    }
    tlog("[tweak] %s", line);
    return JSValueMakeUndefined(c);
}

/* --------------------------------------------------------------- engine */
static JSValueRef js_engine_run(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    char mode[32] = "info";
    if (argc > 0) to_utf8(c, argv[0], mode, sizeof mode);
    int rc = eng_run(mode);
    tlog("[engine] %s -> %d", mode, rc);
    return JSValueMakeNumber(c, rc);
}

static JSValueRef js_engine_log(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)argc; (void)argv; (void)ex;
    return str_val(c, eng_log());
}

/* --------------------------------------------------------------- kernel */
static JSValueRef js_kernel_base(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                 size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)argc; (void)argv; (void)ex;
    uint64_t base = eng_kbase();
    if (!base) return JSValueMakeNull(c);
    char buf[32];
    snprintf(buf, sizeof buf, "0x%llx", (unsigned long long)base);
    return str_val(c, buf);
}

static JSValueRef js_kernel_read(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                 size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    struct krw *k = eng_krw();
    if (!k || argc < 2) {
        JSValueRef e = JSValueMakeUndefined(c);
        (void)e;
        return JSObjectMakeArray(c, 0, NULL, NULL);
    }
    uint64_t addr = parse_u64(c, argv[0]);
    double len_d = JSValueToNumber(c, argv[1], NULL);
    size_t len = (size_t)(len_d < 0 ? 0 : len_d);
    if (len > 4096) len = 4096;
    uint8_t *buf = calloc(1, len ? len : 1);
    if (!buf) return JSObjectMakeArray(c, 0, NULL, NULL);
    JSValueRef *vals = calloc(len ? len : 1, sizeof *vals);
    if (!vals) { free(buf); return JSObjectMakeArray(c, 0, NULL, NULL); }
    size_t got = 0;
    if (k->read(k->ctx, addr, buf, len)) {
        for (size_t i = 0; i < len; i++) vals[i] = JSValueMakeNumber(c, buf[i]);
        got = len;
    }
    JSObjectRef arr = JSObjectMakeArray(c, got, vals, NULL);
    free(vals);
    free(buf);
    return arr;
}

static JSValueRef js_kernel_write(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                  size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    struct krw *k = eng_krw();
    if (!k || argc < 2) return JSValueMakeBoolean(c, false);
    uint64_t addr = parse_u64(c, argv[0]);
    JSObjectRef arr = JSValueToObject(c, argv[1], NULL);
    if (!arr) return JSValueMakeBoolean(c, false);
    JSValueRef lenv = NULL;
    JSStringRef ln = JSStringCreateWithUTF8CString("length");
    JSValueRef prop = JSObjectGetProperty(c, arr, ln, NULL);
    JSStringRelease(ln);
    (void)lenv;
    size_t len = (size_t)JSValueToNumber(c, prop, NULL);
    if (len == 0 || len > 4096) return JSValueMakeBoolean(c, false);
    uint8_t *buf = calloc(1, len);
    if (!buf) return JSValueMakeBoolean(c, false);
    for (size_t i = 0; i < len; i++) {
        JSValueRef v = JSObjectGetPropertyAtIndex(c, arr, (unsigned)i, NULL);
        buf[i] = (uint8_t)JSValueToNumber(c, v, NULL);
    }
    bool ok = k->write(k->ctx, addr, buf, len);
    free(buf);
    return JSValueMakeBoolean(c, ok);
}

static JSValueRef js_kernel_probe(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                  size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    if (argc < 2) return JSValueMakeBoolean(c, false);
    uint64_t addr = parse_u64(c, argv[0]);
    uint64_t expect = parse_u64(c, argv[1]);
    int rc = eng_krw_probe(addr, expect);
    tlog("[kernel] probe 0x%llx -> %d", (unsigned long long)addr, rc);
    return JSValueMakeBoolean(c, rc == 0);
}

static JSValueRef js_kernel_setleak(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                    size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    if (argc < 1) return JSValueMakeBoolean(c, false);
    uint64_t leak = parse_u64(c, argv[0]);
    eng_set_leak(leak);
    tlog("[kernel] leak 0x%llx", (unsigned long long)leak);
    return JSValueMakeBoolean(c, true);
}

/* -------------------------------------------------------------- offsets */
static JSValueRef js_offsets_get(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                 size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    if (argc < 1) return JSValueMakeNull(c);
    char key[64];
    to_utf8(c, argv[0], key, sizeof key);
    uint64_t v = 0;
    if (eng_offsets_get(key, &v) != 0) return JSValueMakeNull(c);
    return JSValueMakeNumber(c, (double)v);
}

/* ----------------------------------------------------------------- wasm */
static JSValueRef js_wasm_load(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                               size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
#if HAVE_WASM3
    if (argc < 1 || g_tw.nmods >= 8) return JSValueMakeNumber(c, -1);
    JSObjectRef arr = JSValueToObject(c, argv[0], NULL);
    if (!arr) return JSValueMakeNumber(c, -1);
    JSStringRef ln = JSStringCreateWithUTF8CString("length");
    size_t len = (size_t)JSValueToNumber(c, JSObjectGetProperty(c, arr, ln, NULL), NULL);
    JSStringRelease(ln);
    if (len == 0 || len > (1 << 20)) return JSValueMakeNumber(c, -1);
    uint8_t *code = calloc(1, len);
    if (!code) return JSValueMakeNumber(c, -1);
    for (size_t i = 0; i < len; i++) {
        JSValueRef v = JSObjectGetPropertyAtIndex(c, arr, (unsigned)i, NULL);
        code[i] = (uint8_t)JSValueToNumber(c, v, NULL);
    }
    if (!g_tw.env) g_tw.env = m3_NewEnvironment();
    IM3Runtime rt = m3_NewRuntime(g_tw.env, 64 * 1024, NULL);
    IM3Module mod = NULL;
    M3Result r = rt ? m3_ParseModule(g_tw.env, &mod, code, (uint32_t)len) : "no runtime";
    if (!r && rt) r = m3_LoadModule(rt, mod);
    free(code);
    if (r) { tlog("[wasm] load failed: %s", r); return JSValueMakeNumber(c, -1); }
    g_tw.mods[g_tw.nmods].rt = rt;
    return JSValueMakeNumber(c, g_tw.nmods++);
#else
    (void)argc; (void)argv;
    tlog("[wasm] wasm3 not compiled in (vendor/wasm3 missing)");
    return JSValueMakeNumber(c, -1);
#endif
}

static JSValueRef js_wasm_call(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                               size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
#if HAVE_WASM3
    if (argc < 2) return JSValueMakeNull(c);
    int h = (int)JSValueToNumber(c, argv[0], NULL);
    if (h < 0 || h >= g_tw.nmods) return JSValueMakeNull(c);
    char name[128];
    to_utf8(c, argv[1], name, sizeof name);
    IM3Function f = NULL;
    M3Result r = m3_FindFunction(&f, g_tw.mods[h].rt, name);
    if (r) { tlog("[wasm] %s: %s", name, r); return JSValueMakeNull(c); }
    uint32_t sink = 0;
    uint64_t a = argc > 2 ? (uint64_t)JSValueToNumber(c, argv[2], NULL) : 0;
    uint64_t b = argc > 3 ? (uint64_t)JSValueToNumber(c, argv[3], NULL) : 0;
    uint64_t out = 0;
    r = m3_CallV(f, a, b, &sink);
    if (r) { tlog("[wasm] call %s: %s", name, r); return JSValueMakeNull(c); }
    if (m3_GetResultsV(f, &out) != m3Err_none) out = 0;
    return JSValueMakeNumber(c, (double)out);
#else
    (void)argc; (void)argv;
    return JSValueMakeNull(c);
#endif
}

/* --------------------------------------------------------------- tweaks */
static int run_script(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { tlog("[tweak] cannot open %s", path); return -1; }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    rewind(f);
    if (n <= 0 || n > (1 << 20)) { fclose(f); return -1; }
    char *src = calloc(1, (size_t)n + 1);
    if (!src) { fclose(f); return -1; }
    size_t rd = fread(src, 1, (size_t)n, f);
    fclose(f);
    src[rd] = '\0';

    tlog("[tweak] run %s", path);
    JSStringRef js = JSStringCreateWithUTF8CString(src);
    JSValueRef ex = NULL;
    JSEvaluateScript(g_tw.js, js, NULL, NULL, 1, &ex);
    JSStringRelease(js);
    free(src);
    if (ex) {
        char msg[512];
        to_utf8(g_tw.js, ex, msg, sizeof msg);
        tlog("[tweak] exception: %s", msg);
        return -1;
    }
    return 0;
}

static JSValueRef js_tweaks_list(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                 size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)argc; (void)argv; (void)ex;
    DIR *d = opendir(g_tw.dir);
    if (!d) return JSObjectMakeArray(c, 0, NULL, NULL);
    JSValueRef vals[256];
    size_t n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < 256) {
        size_t l = strlen(e->d_name);
        if (l < 4 || strcmp(e->d_name + l - 3, ".js") != 0) continue;
        vals[n++] = str_val(c, e->d_name);
    }
    closedir(d);
    return JSObjectMakeArray(c, n, vals, NULL);
}

static JSValueRef js_tweaks_run(JSContextRef c, JSObjectRef fn, JSObjectRef self,
                                size_t argc, const JSValueRef argv[], JSValueRef *ex) {
    (void)fn; (void)self; (void)ex;
    if (argc < 1) return JSValueMakeNumber(c, -1);
    char name[256];
    to_utf8(c, argv[0], name, sizeof name);
    return JSValueMakeNumber(c, tweak_run_file(name));
}

/* ---------------------------------------------------------------- setup */
int tweak_init(const char *dir) {
    if (g_ready) return 0;
    if (!dir) return -1;
    snprintf(g_tw.dir, sizeof g_tw.dir, "%s", dir);
    g_tw.js = JSGlobalContextCreate(NULL);
    JSObjectRef g = JSContextGetGlobalObject(g_tw.js);

    set_fn(g_tw.js, g, "log", js_log);

    JSObjectRef eng = JSObjectMake(g_tw.js, NULL, NULL);
    set_fn(g_tw.js, eng, "run", js_engine_run);
    set_fn(g_tw.js, eng, "log", js_engine_log);
    JSStringRef kn = JSStringCreateWithUTF8CString("engine");
    JSObjectSetProperty(g_tw.js, g, kn, eng, kJSPropertyAttributeNone, NULL);

    JSObjectRef kern = JSObjectMake(g_tw.js, NULL, NULL);
    set_fn(g_tw.js, kern, "base", js_kernel_base);
    set_fn(g_tw.js, kern, "probe", js_kernel_probe);
    set_fn(g_tw.js, kern, "setleak", js_kernel_setleak);
    set_fn(g_tw.js, kern, "read", js_kernel_read);
    set_fn(g_tw.js, kern, "write", js_kernel_write);
    JSStringRef kk = JSStringCreateWithUTF8CString("kernel");
    JSObjectSetProperty(g_tw.js, g, kk, kern, kJSPropertyAttributeNone, NULL);

    JSObjectRef offs = JSObjectMake(g_tw.js, NULL, NULL);
    set_fn(g_tw.js, offs, "get", js_offsets_get);
    JSStringRef ok = JSStringCreateWithUTF8CString("offsets");
    JSObjectSetProperty(g_tw.js, g, ok, offs, kJSPropertyAttributeNone, NULL);

    JSObjectRef w = JSObjectMake(g_tw.js, NULL, NULL);
    set_fn(g_tw.js, w, "load", js_wasm_load);
    set_fn(g_tw.js, w, "call", js_wasm_call);
    JSStringRef wk = JSStringCreateWithUTF8CString("wasm");
    JSObjectSetProperty(g_tw.js, g, wk, w, kJSPropertyAttributeNone, NULL);

    JSObjectRef tw = JSObjectMake(g_tw.js, NULL, NULL);
    set_fn(g_tw.js, tw, "list", js_tweaks_list);
    set_fn(g_tw.js, tw, "run", js_tweaks_run);
    JSStringRef tk = JSStringCreateWithUTF8CString("tweaks");
    JSObjectSetProperty(g_tw.js, g, tk, tw, kJSPropertyAttributeNone, NULL);

    g_ready = 1;
    tlog("[tweak] host ready — %s", g_tw.dir);
    return 0;
}

int tweak_run_file(const char *name) {
    if (!g_ready) return -1;
    char path[768];
    if (strstr(name, "..")) return -1;
    if (name[0] == '/') snprintf(path, sizeof path, "%s", name);
    else snprintf(path, sizeof path, "%s/%s", g_tw.dir, name);
    return run_script(path);
}

#endif /* __APPLE__ */
