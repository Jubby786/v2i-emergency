/* run: node --test tests/sim.test.mjs */
import "../src/sim.js"; import test from "node:test"; import assert from "node:assert/strict";
const { World, Verifier, ATTACKS, makePKI, makeMsg, P, APP } = globalThis.V2I; const pki = await makePKI();
const run = async (o, end = 420, each) => { const w = new World({ pki, seed: 6, traffic: "heavy", ...o }); let sent = false; while (w.t < end) { if (!sent && w.t >= 166) { w.spawnEV(o.dir || "W"); sent = true; } await w.step(); each && each(w); } return w; };

test("no collisions and no crossing cars in the junction, all directions and systems", async () => {
  for (const dir of APP) for (const o of [{ system: "none" }, { system: "secure" }, { system: "open", attacker: true, attackFrom: "N" }]) { const w = await run({ ...o, dir }); assert.equal(w.stats.crash, 0); assert.equal(w.stats.conflict, 0); } });
test("never two green roads, clearance times always kept", async () => {
  let prev = null, len = 0; await run({ system: "open", attacker: true }, 420, w => { const c = w.ctl, st = c.st; const green = [w.ctl.color("W"), w.ctl.color("N")].filter(x => x !== "R").length; assert.ok(green <= 1);
    if (st === prev) len++; else { if (prev === "Y") assert.ok(len * P.dt >= P.yellow - 0.11); if (prev === "A") assert.ok(len * P.dt >= P.allRed - 0.11); if (prev === "G" && w.t > 40) assert.ok(len * P.dt >= P.minGreen - 0.11 && len * P.dt <= P.maxGreen + 0.3); prev = st; len = 1; } }); });
test("counter: the error stays small although loops miss 2% of cars", async () => { for (const seed of [1, 2, 3]) { const w = await run({ system: "none", seed }); assert.ok(w.stats.err / w.stats.errN < 1); } });
test("same seed gives the same run", async () => { const a = await run({ system: "secure" }), b = await run({ system: "secure" }); assert.equal(a.lastEv.time, b.lastEv.time); });
test("an attack does not change the ambulance's time when checks are on", async () => { const a = await run({ system: "secure" }), b = await run({ system: "secure", attacker: true, attackFrom: "N" }); assert.equal(a.lastEv.time, b.lastEv.time); assert.ok(b.stats.rejected > 100); });
test("the real message is accepted once", async () => { const v = new Verifier(pki), m = await makeMsg(pki.keys.amb, pki.certs.amb, { ts: 10 }); assert.ok((await v.verify(m, 10)).ok); assert.equal((await v.verify(m, 10.5)).step, "replay"); });
for (const [k, A] of Object.entries(ATTACKS)) test(`refused: ${A.n}`, async () => { const v = new Verifier(pki), cap = await makeMsg(pki.keys.amb, pki.certs.amb, { dist: 200, ts: 100 }); await v.verify(cap, 100); assert.equal((await v.verify(await A.make(pki, 100, "N", cap), 100.2)).ok, false); });
test("priority ends 5 s after the last message", async () => { const w = new World({ pki, seed: 2, system: "open" }); await w.step(); w.ctl.onRequest(w.t, { type: "PRIORITY_REQUEST", vid: "X", role: "fire", approach: "N", dist: 50, speed: 10 }); for (let i = 0; i < 60; i++) await w.step(); assert.equal(w.ctl.reqs.size, 0); });
test("a copied world continues exactly like the original", async () => { const w = new World({ pki, seed: 4, traffic: "heavy", system: "secure" }); while (w.t < 200) await w.step(); const c = w.clone("secure"); for (let i = 0; i < 600; i++) { await w.step(); await c.step(); } assert.deepEqual(c.lanes, w.lanes); assert.equal(c.count.W.n, w.count.W.n); });
test("a blocked vehicle gets no priority, a new registered one does", async () => { const { newKey, issueCert } = globalThis.V2I; const p2 = { ...pki, revoked: new Set() }, key = await newKey(), cert = await issueCert(pki.ca, "CITY-CA", key, { vid: "AMB-77", role: "ambulance", region: "ASTANA", notAfter: 1e9 });
  for (const block of [false, true]) { if (block) p2.revoked.add("AMB-77"); const w = new World({ pki: p2, seed: 6, traffic: "heavy", junction: "INT-002" }); while (w.t < 166) await w.step(); w.spawnEV("W", { vid: "AMB-77", role: "ambulance", key, cert }); while (!w.lastEv) await w.step(); assert.equal(w.stats.accepted > 0, !block); assert.equal(w.stats.rejected > 0, block); assert.equal(w.stats.crash, 0); } });
test("own junction settings are used", async () => { const w = new World({ pki, seed: 1, system: "none", cfg: { green: 20 } }); let len = 0, max = 0; while (w.t < 200) { await w.step(); if (w.ctl.st === "G") max = Math.max(max, ++len); else len = 0; } assert.ok(max * P.dt <= 20.2 && max * P.dt >= 19.8); });
test("a message dated 30 s in the future is refused", async () => {
  const v = new Verifier(pki);
  const m = await makeMsg(pki.keys.amb, pki.certs.amb, { ts: 130 });
  assert.equal((await v.verify(m, 100)).step, "fresh");
});
