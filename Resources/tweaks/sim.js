// sim.js — prove the krw path end to end, no bug required.
// The simulator lays out a fake kernel image; read/write/creds/AMFI all run
// against it, so the only untested piece left is the trigger.
engine.run("sim");
log(engine.log());

// now the JS kernel object is live, because a primitive is installed
var base = kernel.base();
log("kbase:", base);
var magic = kernel.read(base, 4);
log("magic bytes:", magic.join(","));
