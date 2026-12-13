/* Tweak.h — JS + WebAssembly tweak host (Cyanide-style).
 *
 * A tweak is a .js file dropped in Documents/tweaks. It gets:
 *   log(...args)                  console
 *   engine.run(mode)              "info" | "probe" | "canary" | "chain"
 *   engine.log()                  engine output as a string
 *   kernel.base()                 kernel text base or null
 *   kernel.read(addr, len)        Uint8Array (empty without a primitive)
 *   kernel.write(addr, bytes)     bool
 *   offsets.get(key)              per-build number
 *   wasm.load(number[])           module handle, or -1
 *   wasm.call(handle, "fn", ...)  i32 in / i32 out
 *   tweaks.list()                 file names
 *   tweaks.run(name)              run another tweak
 */
#ifndef TWEAK_H
#define TWEAK_H

/* Creates the JS context and points the loader at `dir`. Idempotent. */
int  tweak_init(const char *dir);

/* Runs one file from the tweak directory (name may include .js). */
int  tweak_run_file(const char *name);

/* Log tail produced by tweaks (shared buffer with the engine log). */
const char *tweak_log(void);

#endif
