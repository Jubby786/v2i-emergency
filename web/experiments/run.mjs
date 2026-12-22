/* Paired Monte Carlo experiment: every scenario gets the same traffic, the same signal phase and the same ambulance.
 * usage: node experiments/run.mjs [runs]      writes results.json */
import "../src/sim.js"; import { writeFileSync } from "node:fs"; import { cpus } from "node:os";
const { World, ATTACKS, Verifier, Believer, makePKI, makeMsg, P, rng, FLOW } = globalThis.V2I;
const N = +process.argv[2] || 300, pki = await makePKI();
const SC = { none: { system: "none" }, open: { system: "open", attacker: true }, secure: { system: "secure" }, secureAtk: { system: "secure", attacker: true },
  nocount: { system: "secure", trigger: "nocount" }, immediate: { system: "secure", trigger: "immediate" } };
const mean = a => a.reduce((x, y) => x + y, 0) / a.length, q = (a, p) => [...a].sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(p * a.length))];
const r1 = x => Math.round(x * 10) / 10, r2 = x => Math.round(x * 100) / 100;
const out = { runs: N, flow: FLOW, sim: {}, safety: { vehicleSteps: 0, crash: 0, conflict: 0 } };
for (const tr of ["light", "normal", "heavy"]) { out.sim[tr] = {}; let base = null;
  for (const [k, o] of Object.entries(SC)) {
    const T = [], D = [], S = []; let err = 0, n = 0, acc = 0, rej = 0;
    for (let seed = 1; seed <= N; seed++) {
      const w = new World({ ...o, seed, traffic: tr, pki }), at = Math.round((140 + rng(seed * 31)() * 70) * 10) / 10;
      while (w.t < at) await w.step();
      const d0 = w.stats.delay, c0 = w.stats.cars; w.spawnEV("W");
      while (w.t < at + 240) await w.step();
      T.push(w.lastEv ? w.lastEv.time : 240); S.push(w.lastEv ? w.lastEv.stopT : 240); D.push((w.stats.delay - d0) / (w.stats.cars - c0));
      err += w.stats.err; n += w.stats.errN; acc += w.stats.accepted; rej += w.stats.rejected;
      out.safety.crash += w.stats.crash; out.safety.conflict += w.stats.conflict; out.safety.vehicleSteps += w.stats.errN / 4;
    }
    if (k === "none") base = T; const diff = T.map((x, i) => base[i] - x), se = Math.sqrt(mean(diff.map(x => (x - mean(diff)) ** 2)) / (N - 1));
    out.sim[tr][k] = { mean: r1(mean(T)), p95: r1(q(T, .95)), stop: r1(mean(S)), stopped: r2(S.filter(x => x > 0).length / N), others: r1(mean(D)), saved: r1(mean(diff)), ci: r1(1.96 * se), countErr: r2(err / n), acc, rej };
    console.log(tr, k, JSON.stringify(out.sim[tr][k]));
  } }
console.log("safety", out.safety);
/* attack catalogue against the real verifier and against a receiver without checks */
out.attacks = [];
for (const [k, A] of Object.entries(ATTACKS)) {
  const now = 100, v = new Verifier(pki), cap = await makeMsg(pki.keys.amb, pki.certs.amb, { approach: "W", dist: 200, speed: 14, ts: now });
  if (!(await v.verify(cap, now)).ok) throw new Error("legitimate message refused");
  const m = await A.make(pki, now, "N", cap), r = await v.verify(m, now + 0.2), o = await new Believer().verify(m);
  out.attacks.push({ k, n: A.n, t: A.t, step: r.step, reason: r.reason, blocked: !r.ok, openAccepts: o.ok });
}
console.table(out.attacks);
/* time to sign and verify one request */
{ const ts = [], tv = [], tf = []; for (let i = 0; i < 1000; i++) { let t = performance.now(); const m = await makeMsg(pki.keys.amb, pki.certs.amb, { approach: "W", dist: 200, speed: 14, ts: i }); ts.push(performance.now() - t);
    const v = new Verifier(pki); t = performance.now(); if (!(await v.verify(m, i)).ok) throw 0; tf.push(performance.now() - t);
    const m2 = await makeMsg(pki.keys.amb, pki.certs.amb, { approach: "W", dist: 190, speed: 14, ts: i }); t = performance.now(); if (!(await v.verify(m2, i)).ok) throw 0; tv.push(performance.now() - t); }
  out.crypto = { n: 1000, sign: r2(q(ts, .5)), first: r2(q(tf, .5)), next: r2(q(tv, .5)), p99: r2(q(tf, .99)), bytes: (await makeMsg(pki.keys.amb, pki.certs.amb, { ts: 1 })).length, cpu: cpus()[0].model, node: process.version }; console.log(out.crypto); }
writeFileSync(new URL("../results.json", import.meta.url), JSON.stringify(out, null, 1));
