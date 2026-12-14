// real.js — the checklist for a live run, in order.
engine.run("real");   // refuses with a reason until everything is bound
log(engine.log());

// Live sequence, once a trigger or an external primitive is installed:
//   kernel.setleak(0xfffffff007004000);   // from your leak
//   kernel.probe(0xfffffff007004000, 0xfeedfacf);
//   engine.run("real");
