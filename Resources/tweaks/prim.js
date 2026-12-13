// prim.js — the conversion layer, and where it stops.
engine.run("prim");
log(engine.log());

// Once a trigger is bound (Engine/Krw.c: krw_bind_oob), this arms the pipes:
//   var ok = kernel.probe(kbase, 0xfeedfacf);
//   log("armed:", ok);
//   var b = kernel.read(kbase, 16);
//   log(b.length, "bytes");
