"use strict";
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
const $ = id => document.getElementById(id);
const pw = $("pw");
let pyAnalyze = null, timer, version = 0;

// Basic JS fallback, deliberately conservative (score never exceeds 79).
function fallback(p) {
  const n = p.length;
  const pool = [[/[a-z]/, 26], [/[A-Z]/, 26], [/\d/, 10], [/[^a-zA-Z0-9]/, 33]]
    .reduce((sum, [re, size]) => sum + (re.test(p) ? size : 0), 0);
  const bits = n * Math.log2(pool || 1);
  const rules = [
    ["At least 12 characters", n >= 12],
    ["At least 16 characters", n >= 16],
    ["No obvious common words", !/passw|p@ss|qwerty|letmein|admin|welcome|iloveyou/i.test(p)],
    ["No repeated characters", !/(.)\1\1/.test(p)],
    ["No simple sequences", !/abc|123|321|qwe|asd/i.test(p)],
    ["No years", !/(19|20)\d\d/.test(p)]
  ];
  const failed = rules.filter(r => !r[1]).length;
  let score = Math.max(0, Math.min(79, Math.round(bits - failed * 8)));
  if (n < 12) score = Math.min(score, 55);
  return {
    score: n ? score : 0,
    rating: n ? ["Very weak", "Weak", "Fair", "Strong"][Math.min(3, Math.floor(score / 20))] + " (basic check)" : "Waiting for input",
    metrics: n ? { Length: n, "Character pool": pool, "Pool entropy (bits)": bits.toFixed(1) } : {},
    crack: {},
    checks: rules.map(([label, ok]) => ({ label, pass: n > 0 && ok })),
    suggestions: n ? rules.filter(r => !r[1]).map(r => "Fix: " + r[0].toLowerCase() + ".") : []
  };
}

function el(tag, text, cls) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
const pairs = obj => Object.entries(obj).flatMap(([k, v]) => [el("dt", k), el("dd", v)]);

function render() {
  let r;
  try { r = pyAnalyze ? JSON.parse(pyAnalyze(pw.value)) : fallback(pw.value); }
  catch { r = fallback(pw.value); }
  $("meter").value = r.score;
  $("rating").textContent = r.rating;
  $("score").textContent = pw.value ? `${r.score} / 100` : "";
  $("checks").replaceChildren(...r.checks.map(c => el("li", c.label, c.pass ? "ok" : "")));
  $("metrics").replaceChildren(...pairs(r.metrics));
  $("crack").replaceChildren(...pairs(Object.keys(r.crack).length ? r.crack : { Estimate: "Needs a password and the Python engine" }));
  $("tips").replaceChildren(...(r.suggestions.length ? r.suggestions : [pw.value ? "No obvious weaknesses found. Use it on one account only." : "Enter a password to see suggestions."]).map(t => el("li", t)));
}

async function checkBreach() {
  const mine = ++version;
  clearTimeout(timer);
  const out = $("breach"), value = pw.value;
  out.textContent = "";
  if (!$("hibp").checked || !value) return;
  timer = setTimeout(async () => {
    try {
      out.textContent = "Checking…";
      const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(value));
      const hex = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
      if (mine !== version) return;
      const res = await fetch("https://api.pwnedpasswords.com/range/" + hex.slice(0, 5),
        { headers: { "Add-Padding": "true" }, credentials: "omit" });
      if (!res.ok) throw new Error();
      const line = (await res.text()).split("\n").find(l => l.startsWith(hex.slice(5) + ":"));
      const count = line ? Number(line.split(":")[1]) : 0;
      if (mine !== version) return;
      out.textContent = count
        ? `Found ${count.toLocaleString()} times in known breaches. Do not use this password, whatever its score.`
        : "Not found in this breach database. That does not prove it is safe.";
    } catch {
      if (mine === version) out.textContent = "Breach check unavailable. Try again later.";
    }
  }, 700);
}

function update() { render(); checkBreach(); }

// Unbiased cryptographic random integer in [0, max).
function rand(max) {
  const a = new Uint32Array(1), limit = 2 ** 32 - (2 ** 32 % max);
  do crypto.getRandomValues(a); while (a[0] >= limit);
  return a[0] % max;
}
const pick = s => s[rand(s.length)];
const C = "bdfghjklmnprstvz", V = "aeiou";
// Five made-up words, about 83 bits of randomness.
const passphrase = () => Array.from({ length: 5 }, () => pick(C) + pick(V) + pick(C) + pick(V) + pick(C)).join("-");
const randomString = () => Array.from({ length: 20 }, () => pick("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?")).join("");

function fill(value, note) {
  pw.value = value;
  pw.type = "text";
  $("toggle").textContent = "Hide";
  $("note").textContent = note;
  update();
}
$("gen").onclick = () => fill(passphrase(), "Generated on this device. Save it in a password manager.");
$("weak").onclick = () => fill(["password123", "P@ssw0rd2024", "qwerty111", "abcabc1990"][rand(4)], "Local test input (weak). Never use it for an account.");
$("strong").onclick = () => fill(randomString(), "Local test input (strong). Generated on this device.");
$("toggle").onclick = () => {
  pw.type = pw.type === "password" ? "text" : "password";
  $("toggle").textContent = pw.type === "password" ? "Show" : "Hide";
};
$("copy").onclick = async () => {
  if (!pw.value) return;
  try {
    await navigator.clipboard.writeText(pw.value);
    $("note").textContent = "Copied. Other apps may be able to read your clipboard.";
  } catch { $("note").textContent = "Copy failed. Show the password and copy it manually."; }
};
pw.oninput = () => { $("note").textContent = ""; update(); };
$("hibp").onchange = checkBreach;

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = src; s.onload = resolve; s.onerror = reject;
    document.head.append(s);
  });
}
async function initPython() {
  const slow = setTimeout(() => { $("engine").textContent = "Python is slow to load. Using basic JavaScript checks for now."; }, 8000);
  try {
    await loadScript(PYODIDE + "pyodide.js");
    const py = await loadPyodide({ indexURL: PYODIDE });
    const res = await fetch("analyzer.py");
    if (!res.ok) throw new Error();
    py.runPython(await res.text());
    pyAnalyze = py.globals.get("analyze_json");
    $("engine").textContent = "Python engine ready.";
    render();
  } catch {
    $("engine").textContent = "Python engine unavailable. Using basic JavaScript checks. Reload to retry.";
  } finally { clearTimeout(slow); }
}
render();
initPython();
