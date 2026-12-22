/* Secure V2I emergency vehicle priority: simulation engine.
 * The same file runs in the browser (live demo) and in Node.js (experiments and tests).
 * Parts: 1) security: certificates, signing, verification at the roadside unit (RSU)
 *        2) traffic: every vehicle is simulated separately with the Intelligent Driver Model (IDM)
 *        3) counting: two loop detectors per approach
 *        4) signal controller: fixed plan + queue-aware priority + safety rules
 */
(function (root) {
"use strict";
const subtle = (root.crypto || {}).subtle;
const enc = new TextEncoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

/* seeded random numbers, so every run can be repeated exactly */
function rng(seed) {
  let a = seed >>> 0;
  const f = () => { a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  f.state = () => a; return f;
}

/* ------------------------------------------------------------------ parameters */
const P = {
  dt: 0.1,
  approach: 500, exit: 170,          // m simulated before / after the stop line
  v0: 13.9, evV0: 16.7,              // desired speeds: 50 km/h cars, 60 km/h emergency vehicle
  a: 2.0, b: 2.5, T: 1.2, s0: 2.0,   // IDM: acceleration, comfortable braking, time gap, standstill gap
  len: 4.6, evLen: 6.0,
  boxIn: 3, boxOut: 14,              // m after the stop line where paths of crossing traffic conflict
  zone: 120,                         // m between the entry loop and the stop line
  missP: 0.02,                       // probability that a loop misses a vehicle
  green: 30, yellow: 3, allRed: 2, minGreen: 7, maxGreen: 60,
  lost: 0.6, headway: 2.1, margin: 4,// queue discharge used by the controller, measured by experiments/calibrate.mjs
  range: 400, msgEvery: 1.0, lossP: 0.05, reqTimeout: 5,
  fresh: 2.0,                        // s, maximum age of a message
};
const FLOW = { light: [300, 250], normal: [450, 380], heavy: [620, 540] }; // veh/h per approach on [E-W, N-S]
const APP = ["W", "E", "N", "S"];                  // approach = side the vehicle comes from
const AXIS = { W: 0, E: 0, N: 1, S: 1 };           // 0 = E-W, 1 = N-S
const AXN = ["west-east road", "north-south road"], SIDE = { W: "the west", E: "the east", N: "the north", S: "the south" };
const PRIO = { ambulance: 1, fire: 1, police: 2 };

/* ------------------------------------------------------------------ 1. security */
const ALG = { name: "ECDSA", namedCurve: "P-256" }, SIG = { name: "ECDSA", hash: "SHA-256" };
const newKey = () => subtle.generateKey(ALG, true, ["sign", "verify"]);
const signStr = async (key, s) => b64(await subtle.sign(SIG, key.privateKey, enc.encode(s)));

async function issueCert(ca, issuer, key, fields) {
  const body = JSON.stringify({ issuer, ...fields, pub: b64(await subtle.exportKey("raw", key.publicKey)) });
  return { body, sig: await signStr(ca, body) };
}
/* keys and certificates of the demo; private keys exist only in this page's memory */
async function makePKI() {
  const ca = await newKey(), fakeCa = await newKey(), amb = await newKey(), atk = await newKey(), civ = await newKey(),
        lost = await newKey(), old = await newKey(), pol = await newKey();
  const f = (vid, role, notAfter = 1e9, region = "ASTANA") => ({ vid, role, region, notAfter });
  return { ca, keys: { amb, atk, civ, lost, old, pol },
    certs: {
      amb: await issueCert(ca, "CITY-CA", amb, f("AMB-01", "ambulance")),
      civ: await issueCert(ca, "CITY-CA", civ, f("CAR-555", "civilian")),
      lost: await issueCert(ca, "CITY-CA", lost, f("AMB-09", "ambulance")),
      old: await issueCert(ca, "CITY-CA", old, f("AMB-03", "ambulance", -1)),
      pol: await issueCert(ca, "CITY-CA", pol, f("POL-12", "police")),
      atk: await issueCert(fakeCa, "EVIL-CA", atk, f("FIRE-66", "fire")),
      atkSameName: await issueCert(fakeCa, "CITY-CA", atk, f("FIRE-66", "fire")),
    }, revoked: new Set(["AMB-09"]) };
}
let nonceN = 0;
function makeBody(o) {
  return { type: "PRIORITY_REQUEST", vid: "AMB-01", role: "ambulance", junction: "INT-001", approach: "W",
    dist: 200, speed: 14, ts: 0, nonce: (++nonceN).toString(16).padStart(6, "0") + Math.random().toString(16).slice(2, 10), ...o };
}
async function makeMsg(key, cert, o) {
  const body = JSON.stringify(makeBody(o));
  return JSON.stringify({ body, cert, sig: await signStr(key, body) });
}

/* the checks, in the order the RSU makes them */
const CHECKS = [
  ["format", "Message is well formed"], ["cert", "Certificate issued by the city CA"],
  ["valid", "Certificate not expired or revoked"], ["role", "Vehicle is allowed to ask for priority"],
  ["sign", "Signature matches the message"], ["place", "Addressed to this junction"],
  ["fresh", "Sent less than 2 s ago"], ["replay", "Not seen before"], ["physics", "Position and speed are possible"]];
class Verifier {
  constructor(pki, junction = "INT-001") { this.pki = pki; this.junction = junction; this.certs = new Map(); this.seen = new Map(); }
  async verify(raw, now) {
    const t0 = performance.now(), r = await this._run(raw, now);
    r.ms = performance.now() - t0; r.failed = r.ok ? null : r.step; return r;
  }
  async _run(raw, now) {
    const bad = (step, reason, m) => ({ ok: false, step, reason, m });
    let msg, m, c;
    try { msg = JSON.parse(raw); m = JSON.parse(msg.body); c = JSON.parse(msg.cert.body);
      if (m.type !== "PRIORITY_REQUEST" && m.type !== "CANCEL") throw 0;
      if (!APP.includes(m.approach) || ![m.dist, m.speed, m.ts].every(Number.isFinite) || typeof m.nonce !== "string" || typeof msg.sig !== "string") throw 0;
    } catch (e) { return bad("format", "malformed message"); }
    if (c.issuer !== "CITY-CA") return bad("cert", "unknown certificate issuer", m);
    const id = msg.cert.body + msg.cert.sig; let pub = this.certs.get(id);
    try {
      if (!pub) {
        if (!await subtle.verify(SIG, this.pki.ca.publicKey, unb64(msg.cert.sig), enc.encode(msg.cert.body))) return bad("cert", "certificate signature is false", m);
        pub = await subtle.importKey("raw", unb64(c.pub), ALG, false, ["verify"]); this.certs.set(id, pub);
      }
    } catch (e) { return bad("cert", "certificate is unreadable", m); }
    if (c.notAfter < now) return bad("valid", "certificate expired", m);
    if (this.pki.revoked.has(c.vid)) return bad("valid", "certificate revoked", m);
    if (!PRIO[c.role]) return bad("role", "not an emergency vehicle", m);
    if (m.vid !== c.vid || m.role !== c.role) return bad("role", "identity differs from the certificate", m);
    let ok = false; try { ok = await subtle.verify(SIG, pub, unb64(msg.sig), enc.encode(msg.body)); } catch (e) { /* false */ }
    if (!ok) return bad("sign", "signature does not match", m);
    if (m.junction !== this.junction) return bad("place", "addressed to another junction", m);
    if (Math.abs(now - m.ts) > P.fresh) return bad("fresh", "message is too old", m);
    for (const [k, t] of this.seen) if (now - t > 3 * P.fresh) this.seen.delete(k);
    if (this.seen.has(m.nonce)) return bad("replay", "replayed message", m);
    this.seen.set(m.nonce, now);
    if (m.dist < -60 || m.dist > P.range + 100) return bad("physics", "impossible position", m);
    if (m.speed < 0 || m.speed > 50) return bad("physics", "impossible speed", m);
    return { ok: true, reason: "accepted", m };
  }
}
/* no protection: reads the message and believes it */
class Believer {
  async verify(raw) { const t0 = performance.now(); let m; try { m = JSON.parse(JSON.parse(raw).body); } catch (e) { return { ok: false, step: "format", reason: "malformed message", ms: 0 }; }
    return { ok: true, reason: "accepted without checks", m, ms: performance.now() - t0 }; }
}

/* attack catalogue: each entry builds one hostile message; `cap` is a message captured from the real ambulance */
const near = (now, ap) => ({ approach: ap, dist: 60, speed: 12, ts: now });
const fire = (now, ap) => ({ ...near(now, ap), vid: "FIRE-66", role: "fire" });
const ATTACKS = {
  selfca: { n: "Fake fire engine with its own certificate", t: "Spoofing", make: (k, now, ap) => makeMsg(k.keys.atk, k.certs.atk, fire(now, ap)) },
  selfca2: { n: "Fake certificate authority with the city's name", t: "Spoofing", make: (k, now, ap) => makeMsg(k.keys.atk, k.certs.atkSameName, fire(now, ap)) },
  copied: { n: "Copied ambulance certificate, wrong key", t: "Spoofing", make: (k, now, ap) => makeMsg(k.keys.atk, k.certs.amb, near(now, ap)) },
  tamper: { n: "Real message, direction changed", t: "Tampering", make: async (k, now, ap, cap) => { const m = JSON.parse(cap || await makeMsg(k.keys.amb, k.certs.amb, near(now, "W"))); m.body = JSON.stringify({ ...JSON.parse(m.body), approach: ap, dist: 60, speed: 12, ts: now }); return JSON.stringify(m); } },
  replay: { n: "Recorded message sent again at once", t: "Replay", twice: true, make: async (k, now, ap, cap) => cap || makeMsg(k.keys.amb, k.certs.amb, near(now, ap)) },
  replayOld: { n: "Recorded message sent again 30 s later", t: "Replay", make: (k, now, ap) => makeMsg(k.keys.amb, k.certs.amb, near(now - 30, ap)) },
  stolen: { n: "Stolen ambulance unit, certificate revoked", t: "Spoofing", make: (k, now, ap) => makeMsg(k.keys.lost, k.certs.lost, { ...near(now, ap), vid: "AMB-09" }) },
  expired: { n: "Expired certificate", t: "Spoofing", make: (k, now, ap) => makeMsg(k.keys.old, k.certs.old, { ...near(now, ap), vid: "AMB-03" }) },
  civilian: { n: "Ordinary car asks for priority", t: "Elevation of privilege", make: (k, now, ap) => makeMsg(k.keys.civ, k.certs.civ, { ...near(now, ap), vid: "CAR-555", role: "civilian" }) },
  role: { n: "Police unit claims to be a fire engine", t: "Elevation of privilege", make: (k, now, ap) => makeMsg(k.keys.pol, k.certs.pol, { ...near(now, ap), vid: "POL-12", role: "fire" }) },
  identity: { n: "Police unit uses the ambulance's ID", t: "Spoofing", make: (k, now, ap) => makeMsg(k.keys.pol, k.certs.pol, near(now, ap)) },
  other: { n: "Message meant for another junction", t: "Replay", make: (k, now, ap) => makeMsg(k.keys.amb, k.certs.amb, { ...near(now, ap), junction: "INT-002" }) },
  far: { n: "Valid key, vehicle 5 km away", t: "Insider misuse", make: (k, now, ap) => makeMsg(k.keys.amb, k.certs.amb, { ...near(now, ap), dist: 5000 }) },
  fast: { n: "Valid key, speed 324 km/h", t: "Insider misuse", make: (k, now, ap) => makeMsg(k.keys.amb, k.certs.amb, { ...near(now, ap), speed: 90 }) },
  garbage: { n: "Broken packet", t: "Denial of service", make: async () => "{\"body\":\"%%%" },
};

/* ------------------------------------------------------------------ 3. counting */
class Counter {
  constructor(rand) { this.rand = rand; this.q = []; this.in = 0; this.out = 0; this.lastOut = -99; this.hist = []; this.flashIn = -9; this.flashOut = -9; }
  enter(t) { if (this.rand() < P.missP) return; this.in++; this.q.push(t); this.hist.push(t); this.flashIn = t; }
  leave(t) { this.lastOut = t; if (this.rand() < P.missP) return; this.out++; this.q.shift(); this.flashOut = t; }
  /* self-correction: long green and nobody crosses the stop line -> the queue is empty, drop ghosts */
  tidy(t, greenFor) { if (greenFor > 6 && t - this.lastOut > 5) this.q = this.q.filter(x => t - x < P.zone / P.v0 + 5);
    while (this.hist.length && t - this.hist[0] > 60) this.hist.shift(); }
  get n() { return this.q.length; }
  before(t) { return this.q.filter(x => x < t).length; }
  flow(t) { return this.hist.length / Math.min(60, Math.max(20, t)); }           // vehicles per second, last minute
}

/* ------------------------------------------------------------------ 4. controller */
class Controller {
  constructor(counters, opt) { this.c = counters; this.opt = opt; this.p = { ...P, ...opt.cfg }; this.phase = 0; this.st = "G"; this.ts = 0; this.reqs = new Map(); this.guard = false; this.mode = "normal"; this.calc = null; this.log = []; }
  color(ap) { return AXIS[ap] !== this.phase ? "R" : this.st === "A" ? "R" : this.st; }
  say(t, s, k) { this.log.push({ t, s, k }); }
  onRequest(t, m) {
    if (m.type === "CANCEL") { if (this.reqs.delete(m.vid)) this.say(t, `${m.vid} passed, priority released`, "ok"); return; }
    let r = this.reqs.get(m.vid);
    if (!r) { r = { vid: m.vid, prio: PRIO[m.role] || 3, first: t, zoneT: null }; this.reqs.set(m.vid, r); this.say(t, `${m.vid} (${m.role}) asks for green, coming from ${SIDE[m.approach]}, ${Math.round(m.dist)} m away`, ""); }
    r.ap = m.approach; r.dist = m.dist; r.speed = m.speed; r.last = t;
    if (r.zoneT === null && m.dist <= P.zone) r.zoneT = t;
  }
  /* how long before the vehicle arrives must the light start to change? */
  plan(t, r) {
    const c = this.c[r.ap], axis = AXIS[r.ap], dist = Math.max(0, r.dist - r.speed * (t - r.last)), eta = dist / Math.max(r.speed, 8);
    const counted = r.zoneT === null ? c.n : c.before(r.zoneT - 0.5);
    const coming = dist > P.zone ? c.flow(t) * (dist - P.zone) / P.v0 : 0;         // cars between the entry loop and the vehicle
    const cars = counted + coming;
    let change = 0;
    if (axis !== this.phase) change = this.st === "G" ? Math.max(0, this.p.minGreen - this.ts) + P.yellow + P.allRed : this.st === "Y" ? P.yellow - this.ts + P.allRed : P.allRed - this.ts;
    else if (this.st !== "G") change = this.p.minGreen + 2 * (P.yellow + P.allRed);
    const clear = this.opt.trigger !== "nocount" && cars > 0.5 ? P.lost + P.headway * cars : 0, need = change + clear + this.p.margin;
    return { vid: r.vid, ap: r.ap, dist, eta, counted, coming, cars, change, clear, need, go: this.opt.trigger === "immediate" || eta <= need,
      keep: this.opt.trigger === "immediate" || eta <= need + this.p.minGreen + 2 * (P.yellow + P.allRed) };
  }
  step(t) {
    this.ts += P.dt;
    for (const [k, r] of this.reqs) if (t - r.last > P.reqTimeout) { this.reqs.delete(k); this.say(t, `No message from ${k} for ${P.reqTimeout} s, priority released`, ""); }
    const r = [...this.reqs.values()].sort((a, b) => a.prio - b.prio || a.first - b.first)[0];
    const p = this.calc = r ? this.plan(t, r) : null; this.mode = "normal";
    if (this.st === "G") {
      const same = p && AXIS[p.ap] === this.phase, full = this.guard ? this.ts < this.p.green : false;
      if (this.ts >= this.p.maxGreen && p && same && !this.guard) { this.guard = true; this.say(t, `Green held for ${this.p.maxGreen} s: safety limit, the other road gets its turn`, "bad"); this.go("Y"); }
      else if (full) this.mode = "safety limit";
      else if (p && same && p.keep) { this.mode = "holding green"; if (!r.said) { r.said = 1; this.say(t, `Keeping the ${AXN[this.phase]} green for ${p.vid}`, "ok"); } }
      else if (p && !same && p.go && this.ts >= this.p.minGreen) { this.mode = "switching"; r.said = 1; this.guard = false; this.say(t, `Switching to the ${AXN[AXIS[p.ap]]}: ${p.vid} arrives in ${p.eta.toFixed(0)} s, ${Math.round(p.cars)} cars ahead`, "ok"); this.go("Y"); }
      else { if (p) this.mode = "waiting for the right moment"; if (this.ts >= this.p.green) { this.guard = false; this.go("Y"); } }
    } else if (this.st === "Y") { if (p) this.mode = "switching"; if (this.ts >= P.yellow - 1e-6) this.go("A"); }
    else { if (p) this.mode = "switching"; if (this.ts >= P.allRed - 1e-6) { this.phase ^= 1; this.go("G"); } }
    for (const a of APP) this.c[a].tidy(t, this.color(a) === "G" ? this.ts : 0);
  }
  go(s) { this.st = s; this.ts = 0; }
}

/* ------------------------------------------------------------------ 2. traffic + world */
class World {
  /* opt: seed, traffic, system: none | open | secure, attacker: bool, trigger: queue (count cars) | nocount (ignore the queue) | immediate, pki */
  constructor(opt) {
    this.opt = { traffic: "normal", system: "secure", attacker: false, trigger: "queue", ...opt };
    const s = this.opt.seed || 1;
    this.t = 0; this.rand = rng(s); this.rSense = rng(s * 7 + 3); this.rRadio = rng(s * 13 + 5); this.uid = 0;
    this.lanes = {}; this.next = {}; this.wait = {}; this.count = {};
    for (const a of APP) { this.lanes[a] = []; this.wait[a] = 0; this.count[a] = new Counter(this.rSense); this.next[a] = this.gap(a); }
    this.ctl = new Controller(this.count, this.opt);
    this.setSystem(this.opt.system);
    this.ev = null; this.lastEv = null; this.packets = []; this.lastCheck = null; this.captured = null; this.jobs = [];
    this.stats = { delay: 0, cars: 0, crash: 0, conflict: 0, err: 0, errN: 0, accepted: 0, rejected: 0 };
  }
  setSystem(s) { this.opt.system = s; this.ver = s === "secure" ? new Verifier(this.opt.pki, this.opt.junction) : new Believer(); this.ctl.reqs.clear(); }
  gap(a) { const f = FLOW[this.opt.traffic][AXIS[a]] / 3600; return 1.5 - Math.log(1 - this.rand()) * (1 / f - 1.5); }
  /* unit: { vid, role, key, cert }; without it the demo ambulance AMB-01 is used */
  spawnEV(ap, unit) { if (this.ev || this.pendingEV) return false; this.pendingEV = { ap, t: this.t }; this.unit = unit || null; return true; }
  /* copy of the running world, to answer "what would have happened without priority?" */
  clone(system) {
    const w = new World({ ...this.opt, system }); w.rand = rng(this.rand.state()); w.rSense = rng(this.rSense.state()); w.rRadio = rng(this.rRadio.state());
    Object.assign(w, structuredClone({ t: this.t, uid: this.uid, lanes: this.lanes, next: this.next, wait: this.wait, ev: this.ev, pendingEV: this.pendingEV || null, stats: this.stats }));
    for (const a of APP) { const { rand, ...d } = this.count[a]; Object.assign(w.count[a], structuredClone(d)); w.count[a].rand = w.rSense; }
    w.ctl.phase = this.ctl.phase; w.ctl.st = this.ctl.st; w.ctl.ts = this.ctl.ts; w.ctl.guard = this.ctl.guard; return w;
  }
  tryAdd(a, ev) {
    const L = this.lanes[a], last = L[L.length - 1], v0 = ev ? P.evV0 : P.v0;
    if (last && last.x - last.len < -P.approach + 8) return null;
    let v = v0; if (last) v = Math.min(v, Math.max(last.v, 0) + 1.5 * Math.sqrt(Math.max(0, last.x - last.len + P.approach - 4)) * 0.8);
    const c = { id: ++this.uid, a, x: -P.approach, v, acc: 0, len: ev ? P.evLen : P.len, v0, ev: !!ev, col: Math.floor(this.rand() * 997), t0: this.t, stops: 0, still: false, stopT: 0, go: false };
    L.push(c); return c;
  }
  boxBusy(axis) { for (const a of APP) if (AXIS[a] !== axis) for (const c of this.lanes[a]) if (c.x > 0.5 && c.x - c.len < P.boxOut) return true; return false; }
  async step() {
    const dt = P.dt; this.t = Math.round((this.t + dt) * 10) / 10; const t = this.t;
    if (this.pendingEV) { const c = this.tryAdd(this.pendingEV.ap, true); if (c) { this.ev = c; c.nextMsg = t; this.pendingEV = null; } }
    for (const a of APP) { this.next[a] -= dt; if (this.next[a] <= 0) { this.wait[a]++; this.next[a] += this.gap(a); }
      if (this.wait[a] > 0 && !(this.pendingEV && this.pendingEV.ap === a) && this.tryAdd(a)) { this.wait[a]--; this.stats.cars++; } }
    await this.radio(t);
    this.ctl.step(t);
    const busy = [this.boxBusy(0), this.boxBusy(1)];
    for (const a of APP) {
      const L = this.lanes[a], col = this.ctl.color(a);
      for (let i = 0; i < L.length; i++) {
        const c = L[i]; let acc = P.a * (1 - Math.pow(c.v / c.v0, 4));
        const idm = (gap, dv) => { const s = P.s0 + Math.max(0, c.v * P.T + c.v * dv / (2 * Math.sqrt(P.a * P.b))); return P.a * (1 - Math.pow(c.v / c.v0, 4) - Math.pow(s / Math.max(gap, 0.1), 2)); };
        if (i > 0) acc = Math.min(acc, idm(L[i - 1].x - L[i - 1].len - c.x, c.v - L[i - 1].v));
        if (c.x < 0) {
          const need = c.v * c.v / (2 * Math.max(0.1, -c.x));
          if (col === "G") c.go = false; else if (col === "Y" && need > 3) c.go = true;   // too close to stop on yellow
          const blocked = col === "G" ? busy[AXIS[a]] && need < 5 && -c.x < 40 : !c.go;
          if (blocked) acc = Math.min(acc, idm(-c.x + 1.2, c.v));
        }
        c.acc = Math.max(-8, acc);
      }
      for (const c of L) {
        const v1 = Math.max(0, c.v + c.acc * dt), x0 = c.x; c.x += (c.v + v1) / 2 * dt; c.v = v1;
        if (x0 < -P.zone && c.x >= -P.zone) this.count[a].enter(t);
        if (x0 < 0 && c.x >= 0) { this.count[a].leave(t); if (c.ev) c.nextMsg = t; }   // passed: tell the RSU at once
        if (c.v < 0.5) { c.stopT += dt; if (!c.still) { c.still = true; c.stops++; } } else if (c.v > 2) c.still = false;
        if (!c.ev) this.stats.delay += (1 - Math.min(1, c.v / c.v0)) * dt;
      }
      for (let i = 1; i < L.length; i++) if (L[i - 1].x - L[i - 1].len - L[i].x < 0) this.stats.crash++;
      while (L.length && L[0].x - L[0].len > P.exit) L.shift();
      this.stats.err += Math.abs(this.count[a].n - this.actual(a)); this.stats.errN++;
    }
    const inBox = [0, 0]; for (const a of APP) for (const c of this.lanes[a]) if (c.x > P.boxIn && c.x - c.len < P.boxOut - 3) inBox[AXIS[a]]++;
    if (inBox[0] && inBox[1]) this.stats.conflict++;
    const e = this.ev; if (e && e.x > 15) { this.lastEv = { ap: e.a, time: t - e.t0, stops: e.stops, stopT: e.stopT, at: t }; this.ctl.say(t, `${this.unit ? this.unit.vid : "Ambulance"} crossed the junction after ${(t - e.t0).toFixed(1)} s`, "ok"); this.ev = null; }
  }
  actual(a) { let n = 0; for (const c of this.lanes[a]) if (c.x >= -P.zone && c.x < 0) n++; return n; }
  /* messages: the ambulance, a permanent attacker and single attacks started by hand */
  async radio(t) {
    const k = this.opt.pki, e = this.ev;
    if (this.opt.system !== "none") {
      if (e && t >= e.nextMsg) { e.nextMsg = t + P.msgEvery; const d = -e.x;
        if (d <= P.range && !e.quiet) { const passed = d < 0 || e.end; if (e.end) e.quiet = true; const u = this.unit || { vid: "AMB-01", role: "ambulance", key: k.keys.amb, cert: k.certs.amb };
          const m = await makeMsg(u.key, u.cert, { vid: u.vid, role: u.role, junction: this.opt.junction || "INT-001", approach: e.a, dist: Math.max(-50, d), speed: e.v, ts: t, ...(passed ? { type: "CANCEL" } : {}) });
          if (!passed) this.captured = m; await this.deliver(t, m, "ev", this.rRadio() < P.lossP); } }
      if (this.opt.attacker && Math.abs(t % 1 - 0.5) < 0.04) await this.deliver(t, await ATTACKS.selfca.make(k, t, this.opt.attackFrom || "N"), "atk");
      for (const j of this.jobs) if (t >= j.next && j.left > 0) { j.left--; j.next = t + 1; await this.deliver(t, await j.make(t), "atk"); }
      this.jobs = this.jobs.filter(j => j.left > 0);
    }
  }
  attack(kind, ap, times = 10) { const A = ATTACKS[kind], cap = this.captured, k = this.opt.pki; let first = null;
    this.jobs.push({ left: times, next: this.t, make: async t => { if (kind === "replay" || kind === "replayOld") return first = first || cap || await ATTACKS.replayOld.make(k, t, ap); return A.make(k, t, ap, cap); } }); }
  async deliver(t, raw, from, lost) {
    if (lost) { this.packets.push({ t, from, lost: true }); return; }
    const r = await this.ver.verify(raw, t); r.t = t; r.from = from; this.lastCheck = r;
    this.packets.push({ t, from, ok: r.ok }); if (this.packets.length > 30) this.packets.shift();
    if (r.ok) { this.stats.accepted++; this.ctl.onRequest(t, r.m); }
    else { this.stats.rejected++; this.ctl.say(t, `Rejected: ${r.reason}`, "bad"); }
  }
}

root.V2I = { P, FLOW, APP, AXIS, AXN, CHECKS, ATTACKS, Verifier, Believer, World, makePKI, makeMsg, newKey, issueCert, rng, ready: !!subtle };
})(globalThis);
