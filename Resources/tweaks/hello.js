// hello.js — smallest tweak. Drives the engine and prints its chart.
log("27write tweak host");
engine.run("version");
log(engine.log());

var base = kernel.base();
log("kbase:", base === null ? "no primitive installed" : base);

for (var i = 0; i < tweaks.list().length; i++) {
    log("tweak:", tweaks.list()[i]);
}
