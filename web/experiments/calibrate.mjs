/* Saturation headway and start-up lost time of the simulated traffic: a 14-car queue is released by a green light.
 * The controller uses these two numbers to predict how long a counted queue needs to clear. */
import "../src/sim.js";
const { World, P, makePKI } = globalThis.V2I;
const pki = await makePKI(), H = [], L = [];
for (let seed = 1; seed <= 20; seed++) {
  const w = new World({ seed, pki, system: "none" });
  for (const a of ["W","E","N","S"]) w.next[a] = 1e9;
  for (let i = 0; i < 14; i++) w.lanes.W.push({ id: i, a: "W", x: -1.2 - i * (P.len + P.s0 + 0.4), v: 0, acc: 0, len: P.len, v0: P.v0, col: 0, t0: 0, stops: 0, stopT: 0 });
  w.ctl.phase = 1; w.ctl.st = "A"; w.ctl.ts = P.allRed - 0.1;
  const cars = [...w.lanes.W], cross = {}; let g0 = null;
  while (w.t < 32) { await w.step(); if (g0 === null && w.ctl.color("W") === "G") g0 = w.t; cars.forEach((c, i) => { if (c.x >= 0 && !cross[i]) cross[i] = w.t - g0; }); }
  const h = (cross[11] - cross[3]) / 8; H.push(h); L.push(cross[3] - 4 * h);
  if (seed === 1) console.log("crossing times", Object.values(cross).map(x => x.toFixed(1)).join(" "));
}
const m = a => a.reduce((x, y) => x + y) / a.length;
console.log(`saturation headway ${m(H).toFixed(2)} s/veh -> ${(3600 / m(H)).toFixed(0)} veh/h, start-up lost time ${m(L).toFixed(2)} s`);
