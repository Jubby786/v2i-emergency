/* Puts the engine into the demo page and the app; both also work offline. usage: node build.mjs */
import { readFileSync as r, writeFileSync as w } from "node:fs";
const f = n => r(new URL(n, import.meta.url), "utf8");
w(new URL("index.html", import.meta.url), f("src/page.html").replace("/*SIM*/", () => "\n" + f("src/sim.js")).replace("/*RESULTS*/", () => f("results.json").trim()).replace("/*SEED*/", "6"));
w(new URL("app.html", import.meta.url), f("src/app.html").replace("/*SIM*/", () => "\n" + f("src/sim.js")));
