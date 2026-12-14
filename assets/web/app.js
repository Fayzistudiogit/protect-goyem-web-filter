"use strict";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let status = null, cfg = null, draft = null, meta = null;
let setupStep = 0, setupShown = false;

async function api(path, body) {
  const opt = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json", "X-Steadfast": "1" }, body: JSON.stringify(body),
  };
  const r = await fetch("/api/" + path, opt);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(j.error || r.statusText); e.data = j; throw e; }
  return j;
}

function toast(msg, bad) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast show" + (bad ? " bad" : "");
  clearTimeout(toast.t); toast.t = setTimeout(() => t.className = "toast", 3800);
}

function fmtDur(sec) {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  if (d) return `${d}d ${h}h ${m}m`;
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  return `${m}:${String(s).padStart(2, "0")}`;
}
const num = (n) => (n ?? 0).toLocaleString();
const clone = (o) => JSON.parse(JSON.stringify(o));
const dirty = () => cfg && draft && JSON.stringify(cfg) !== JSON.stringify(draft);

function modal(html) { $("#modalBody").innerHTML = html; $("#modal").classList.add("show"); }
function closeModal() { $("#modal").classList.remove("show"); }
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal" || e.target.dataset.close !== undefined) closeModal(); });

// ---------- tabs ----------
function showTab(name) {
  $$("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
  $$(".tab").forEach((t) => t.classList.toggle("on", t.id === "tab-" + name));
  if (name === "activity") loadActivity();
}
$$("#tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

// ---------- status ----------
async function refreshStatus() {
  try { status = await api("status"); } catch { return; }
  renderStatus();
  renderLock();
  if (!status.lock.setupDone && !setupShown && cfg) openSetup();
}

function renderStatus() {
  const L = status.lock, S = status.stats;
  const pill = $("#lockpill");
  if (!L.setupDone) { pill.className = "pill unlocked"; pill.textContent = `Setup open · ${fmtDur(L.setupSec)}`; }
  else if (L.unlocked) { pill.className = "pill unlocked"; pill.textContent = `Unlocked · ${fmtDur(L.unlockedSec)}`; }
  else { pill.className = "pill locked"; pill.textContent = "🔒 Locked"; }

  const hero = $("#hero");
  hero.className = "hero";
  if (L.pausedSec > 0) {
    hero.classList.add("paused");
    $("#heroEyebrow").textContent = "Paused";
    $("#heroTitle").textContent = "Filtering is paused";
    $("#heroText").textContent = `It turns itself back on in ${fmtDur(L.pausedSec)}.`;
  } else if (L.focusSec > 0) {
    hero.classList.add("focus");
    $("#heroEyebrow").textContent = "Focus mode";
    $("#heroTitle").textContent = `Focus · ${fmtDur(L.focusSec)} left`;
    $("#heroText").textContent = "Social media, chat and your focus list are blocked too.";
  } else {
    $("#heroEyebrow").textContent = "Status";
    $("#heroTitle").textContent = "You're protected";
    const lvl = status.level[0].toUpperCase() + status.level.slice(1);
    $("#heroText").textContent = `${lvl} filtering on every app and browser, ${status.categories} categories, SafeSearch ${status.safeSearch ? "forced" : "off"}.`;
  }
  $("#stBlocked").textContent = num(S.blocked);
  $("#stQueries").textContent = num(S.queries);
  $("#stDomains").textContent = num(S.domains + S.extraDomains);

  const top = status.top || [];
  const max = Math.max(1, ...top.map((t) => t.count));
  const label = labelOf;
  $("#topCats").innerHTML = top.length ? top.slice(0, 7).map((t) =>
    `<div class="bar"><span>${esc(label(t.key))}</span><i style="width:${Math.max(3, t.count / max * 100)}%"></i><em>${num(t.count)}</em></div>`).join("")
    : `<p class="muted">Nothing blocked yet.</p>`;

  const c = cfg || {};
  const layers = [
    [true, `Filtering DNS for every app (${esc(S.upstream || "connecting…")})`],
    [c.safeSearch, "SafeSearch forced on search engines"],
    [c.youtube !== "off", `YouTube Restricted Mode (${esc(c.youtube)})`],
    [c.blockVPN, "VPNs, proxies and Tor blocked"],
    [c.browserPolicies, "Browsers locked to the filter"],
    [status.trustedTime, "Clock checked against internet time"],
    [!!L.hasPartner, L.hasPartner ? `Partner password${L.partnerName ? " held by " + esc(L.partnerName) : ""}` : "No partner password"],
    [!!L.adminUser, L.adminUser ? "Admin rights locked away" : "Your account is still an administrator"],
  ];
  $("#layers").innerHTML = layers.map(([on, t]) => `<li class="${on ? "" : "off"}">${t}</li>`).join("");

  $("#focusState").textContent = L.focusSec > 0 ? `Focus is on for ${fmtDur(L.focusSec)}. Pick a time to extend it.` : "";
}

// ---------- lock tab ----------
function renderLock() {
  const L = status.lock;
  const card = $("#lockCard");
  let html;
  if (L.unlocked) {
    html = `<div><p class="eyebrow">${L.setupDone ? "Unlocked" : "Setup window"}</p>
      <div class="big">${L.setupDone ? "Settings are open for" : "Settings stay open for"} ${fmtDur(L.setupDone ? L.unlockedSec : L.setupSec)}</div>
      <p class="muted">You can loosen settings, pause filtering, or uninstall. It locks again by itself.</p></div>
      <div class="row wrap">
        ${L.pausedSec > 0 ? `<button class="btn warn" data-act="resume">Resume filtering</button>` :
        `<button class="chip" data-pause="15">Pause 15 min</button><button class="chip" data-pause="60">Pause 1 hour</button>`}
        <button class="btn" data-act="relock">Lock again now</button></div>`;
  } else if (L.requestPending && L.requestReady) {
    html = `<div><p class="eyebrow">Time lock finished</p><div class="big">You can unlock now</div>
      <p class="muted">You asked ${L.requestDelayHours} hours ago. Still want to? The unlock lasts 30 minutes.</p></div>
      <div class="row"><button class="btn ghost" data-act="cancel">Never mind</button><button class="btn warn" data-act="claim">Unlock for 30 minutes</button></div>`;
  } else if (L.requestPending) {
    html = `<div><p class="eyebrow">Unlock requested</p><div class="countdown">${fmtDur(L.requestRemainSec)}</div>
      <p class="muted">until the time lock opens${L.trustedTime ? "" : " (only counts while this PC is on until internet time is confirmed)"}. If the urge has passed, cancel it.</p></div>
      <div class="row"><button class="btn" data-act="cancel">Cancel request</button>${L.hasPartner ? `<button class="btn ghost" data-act="partner">Partner unlock</button>` : ""}</div>`;
  } else {
    html = `<div><p class="eyebrow">Locked</p><div class="big">Protection is locked</div>
      <p class="muted">Making things stricter never needs an unlock. Loosening does.</p></div>
      <div class="row wrap">${L.hasPartner ? `<button class="btn" data-act="partner">Partner unlock</button>` : ""}
      <button class="btn ghost" data-act="request">Ask for a time unlock (${status.timeLock} h)</button></div>`;
  }
  if (card.dataset.html !== html) { card.innerHTML = html; card.dataset.html = html; }

  const pb = $("#partnerBox");
  let p;
  if (L.hasPartner) {
    p = `<p>✓ Set${L.partnerName ? ` by <b>${esc(L.partnerName)}</b>` : ""}.</p>` +
      (L.unlocked ? `<div class="row"><button class="btn ghost" data-act="partnerForm">Change</button><button class="btn ghost" data-act="partnerRemove">Remove</button></div>` : "");
  } else {
    p = L.unlocked ? `<button class="btn" data-act="partnerForm">Set a partner password</button>`
      : `<p class="muted">No partner yet. Adding one gives a second way to unlock, so it needs an unlock (or the setup window).</p>`;
  }
  if (pb.dataset.html !== p) { pb.innerHTML = p; pb.dataset.html = p; }

  const ab = $("#adminBox");
  let a;
  if (status.os !== "windows") a = `<p class="muted">Only available on Windows.</p>`;
  else if (L.adminUser) {
    a = `<p>✓ <b>${esc(L.demotedUser ? "Your account" : "")}</b> is a standard user. The locked administrator is <b>${esc(L.adminUser)}</b>.</p>` +
      (L.unlocked ? `<div class="row"><button class="btn ghost" data-act="reveal">Show admin password</button><button class="btn ghost" data-act="restore">Give my admin rights back</button></div>`
        : `<p class="muted">Unlock to see the password or get your admin rights back.</p>`);
  } else a = `<button class="btn" data-act="lockdown">Lock my admin rights away</button>`;
  if (ab.dataset.html !== a) { ab.innerHTML = a; ab.dataset.html = a; }
}

document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-act],[data-pause],[data-focus]");
  if (!b) return;
  try {
    if (b.dataset.focus) { await api("focus", { minutes: +b.dataset.focus }); toast("Focus mode on"); }
    else if (b.dataset.pause) { await api("pause", { minutes: +b.dataset.pause }); toast("Filtering paused"); }
    else await actions[b.dataset.act]?.(b);
  } catch (err) { toast(err.message, true); }
  refreshStatus();
});

const actions = {
  async resume() { await api("resume", {}); toast("Filtering is back on"); },
  async relock() { await api("relock", {}); toast("Locked"); },
  async cancel() { await api("unlock/cancel", {}); toast("Request cancelled. Well done."); },
  async claim() { await api("unlock/claim", {}); toast("Unlocked for 30 minutes"); },
  async request() {
    modal(`<h2>Ask for a time unlock?</h2><p>The unlock opens in <b>${status.timeLock} hours</b>. You can cancel any time before then.</p>
      <p class="muted">If this is an urge, it will pass long before the timer does. Consider closing the laptop and going for a walk.</p>
      <div class="row end"><button class="btn ghost" data-close>Keep it locked</button><button class="btn warn" id="mReq">Start the timer</button></div>`);
    $("#mReq").onclick = async () => { await api("unlock/request", {}); closeModal(); refreshStatus(); };
  },
  async partner() {
    modal(`<h2>Partner unlock</h2><p class="muted">Ask your partner to type their password.</p>
      <form id="mForm"><input type="password" id="mPw" placeholder="Partner password" autocomplete="off"><p class="err" id="mErr"></p>
      <div class="row end"><button type="button" class="btn ghost" data-close>Cancel</button><button class="btn">Unlock</button></div></form>`);
    $("#mPw").focus();
    $("#mForm").onsubmit = async (ev) => {
      ev.preventDefault();
      try { await api("unlock/partner", { password: $("#mPw").value }); closeModal(); toast("Unlocked for 30 minutes"); refreshStatus(); }
      catch (err) { $("#mErr").textContent = err.message; }
    };
  },
  async partnerForm() {
    modal(`<h2>Partner password</h2><p class="muted">Give the keyboard to your partner. They type it; you don't watch.</p>
      <form id="mForm" style="display:grid;gap:8px"><input id="mName" placeholder="Their name (optional)">
      <input type="password" id="mPw" placeholder="Password (8+ characters)" autocomplete="new-password">
      <input type="password" id="mPw2" placeholder="Repeat password" autocomplete="new-password"><p class="err" id="mErr"></p>
      <div class="row end"><button type="button" class="btn ghost" data-close>Cancel</button><button class="btn">Save</button></div></form>`);
    $("#mForm").onsubmit = async (ev) => {
      ev.preventDefault();
      if ($("#mPw").value !== $("#mPw2").value) { $("#mErr").textContent = "Passwords don't match"; return; }
      try { await api("partner", { name: $("#mName").value, password: $("#mPw").value }); closeModal(); toast("Partner password saved"); refreshStatus(); }
      catch (err) { $("#mErr").textContent = err.message; }
    };
  },
  async partnerRemove() { await api("partner/remove", {}); toast("Partner password removed"); },
  async reveal() {
    const r = await api("admin/reveal", {});
    modal(`<h2>Locked administrator</h2><p>User name</p><div class="secret">${esc(r.user)}</div><p style="margin-top:12px">Password</p><div class="secret">${esc(r.password)}</div>
      <p class="muted" style="margin-top:12px">Use it for the task you unlocked for, then close this window.</p><div class="row end"><button class="btn" data-close>Done</button></div>`);
  },
  async restore() { await api("admin/restore", {}); toast("Admin rights restored. Sign out and back in."); },
  async lockdown() {
    modal(`<h2>Lock your admin rights away?</h2>
      <p>Steadfast will create an administrator named <b>SteadfastAdmin</b> with a random password nobody sees, then make the account signed in at the screen a <b>standard user</b>.</p>
      <ul class="muted"><li>Your files, apps and settings stay.</li><li>Installing programs or changing system settings will ask for the admin password.</li>
      <li>You get the password, or your rights back, after an unlock or when uninstalling.</li><li>Sign out and back in for it to take effect.</li></ul>
      <p class="err" id="mErr"></p><div class="row end"><button class="btn ghost" data-close>Not now</button><button class="btn" id="mGo">Lock them away</button></div>`);
    $("#mGo").onclick = async () => {
      $("#mGo").disabled = true;
      try { const r = await api("lockdown", {}); closeModal(); toast(`${r.user} is now a standard user. Sign out and back in.`); refreshStatus(); }
      catch (err) { $("#mErr").textContent = err.message; $("#mGo").disabled = false; }
    };
  },
};

$("#uninstallBtn").onclick = () => {
  if (!status.lock.unlocked) {
    modal(`<h2>Unlock first</h2><p>Uninstalling is only possible while Steadfast is unlocked (partner password or time lock).</p>
      <div class="row end"><button class="btn" data-close>OK</button></div>`);
    return;
  }
  modal(`<h2>Uninstall Steadfast?</h2><p>This removes the filter, its firewall rules and browser policies, gives your admin rights back, and resets DNS to automatic.</p>
    <p class="err" id="mErr"></p><div class="row end"><button class="btn ghost" data-close>Keep it</button><button class="btn red" id="mGo">Uninstall</button></div>`);
  $("#mGo").onclick = async () => {
    try { await api("uninstall", {}); $("#modalBody").innerHTML = `<h2>Removed</h2><p>Steadfast has been uninstalled. You can close this tab.</p>`; }
    catch (err) { $("#mErr").textContent = err.message; }
  };
};

// ---------- filtering tab ----------
function renderLevels(el, current, onPick) {
  const desc = {
    minimal: "Porn, malware, phishing and proxies only.",
    moderate: "Adult content, nudity, gambling, drugs, security threats.",
    default: "Everything sexual, dating, image search, plus the above.",
    high: "Default plus social media, chat, forums, NSFW-heavy sites.",
  };
  el.innerHTML = ["minimal", "moderate", "default", "high"].map((l) =>
    `<button class="level ${l === current ? "on" : ""}" data-level="${l}"><b>${l[0].toUpperCase() + l.slice(1)}</b><span>${desc[l]}</span></button>`).join("");
  $$("[data-level]", el).forEach((b) => b.onclick = () => onPick(b.dataset.level));
}

function renderFilter() {
  renderLevels($("#levels"), draft.level, (l) => { draft.categories = [...meta.levels[l]]; draft.level = l; changed(); });
  const groups = {};
  meta.categories.forEach((c) => (groups[c.group] ||= []).push(c));
  $("#cats").innerHTML = Object.entries(groups).map(([g, cs]) => `<div class="catgroup"><h3>${esc(g)}</h3><div class="catgrid">` +
    cs.map((c) => `<label class="tog"><input type="checkbox" data-cat="${c.key}" ${draft.categories.includes(c.key) ? "checked" : ""}>
      <span>${esc(c.label)}<small>${esc(c.desc)}${c.domains ? ` · ${num(c.domains)} sites` : ""}</small></span></label>`).join("") + `</div></div>`).join("");
  $$("[data-cat]").forEach((i) => i.onchange = () => {
    const k = i.dataset.cat;
    draft.categories = i.checked ? [...new Set([...draft.categories, k])] : draft.categories.filter((x) => x !== k);
    draft.level = detectLevel(draft.categories); renderLevels($("#levels"), draft.level, () => {});
    renderFilter(); changed();
  });
  $$("[data-k]").forEach((el) => {
    const k = el.dataset.k;
    if (el.type === "checkbox") el.checked = !!draft[k]; else el.value = draft[k];
    el.onchange = () => { draft[k] = el.type === "checkbox" ? el.checked : el.value; changed(); };
  });
  $$("[data-list]").forEach((ta) => {
    const k = ta.dataset.list;
    if (document.activeElement !== ta) ta.value = (draft[k] || []).join("\n");
    ta.oninput = () => { draft[k] = ta.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean); changed(true); };
  });
  $("#tlSelect").value = String(draft.timeLockHours);
  if (!$("#tlSelect").value) { $("#tlSelect").insertAdjacentHTML("beforeend", `<option value="${draft.timeLockHours}">${draft.timeLockHours} hours</option>`); $("#tlSelect").value = String(draft.timeLockHours); }
  $("#tlSelect").onchange = () => { draft.timeLockHours = +$("#tlSelect").value; changed(); };
}

function detectLevel(cats) {
  const s = [...cats].sort().join();
  for (const l of ["minimal", "moderate", "default", "high"]) if ([...meta.levels[l]].sort().join() === s) return l;
  return "custom";
}

// ---------- schedule ----------
const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
function renderSchedule() {
  const s = draft.schedule;
  $("#schedOn").checked = s.enabled;
  $("#schedOn").onchange = () => {
    s.enabled = $("#schedOn").checked;
    if (s.enabled && s.days.every((d) => !d || !d.length)) s.days = DAYS.map(() => [{ start: "07:00", end: "22:00" }]);
    renderSchedule(); changed();
  };
  const order = [1, 2, 3, 4, 5, 6, 0];
  $("#days").className = "days" + (s.enabled ? "" : " off");
  $("#days").innerHTML = order.map((d) => {
    const w = (s.days[d] || [])[0];
    return `<div class="day"><b>${DAYS[d]}</b>
      <input type="time" data-d="${d}" data-f="start" value="${w ? w.start : "07:00"}" ${w ? "" : "disabled"}><span>to</span>
      <input type="time" data-d="${d}" data-f="end" value="${w ? w.end : "22:00"}" ${w ? "" : "disabled"}>
      <label class="tog"><input type="checkbox" data-closed="${d}" ${w ? "" : "checked"}><span>No internet</span></label></div>`;
  }).join("");
  $$("#days input[type=time]").forEach((i) => i.onchange = () => {
    const d = +i.dataset.d; s.days[d] = [{ ...(s.days[d] || [{}])[0], [i.dataset.f]: i.value }]; changed();
  });
  $$("[data-closed]").forEach((c) => c.onchange = () => {
    const d = +c.dataset.closed; s.days[d] = c.checked ? [] : [{ start: "07:00", end: "22:00" }]; renderSchedule(); changed();
  });
}
$("#copyMon").onclick = () => { const s = draft.schedule; s.days = s.days.map(() => clone(s.days[1] || [])); renderSchedule(); changed(); };

// ---------- save bar ----------
function changed(fromTyping) {
  $("#savebar").classList.toggle("show", dirty());
  if (!fromTyping) { renderFilter(); }
}
$("#discardBtn").onclick = () => { draft = clone(cfg); renderAll(); changed(); };
$("#saveBtn").onclick = async () => {
  try {
    const chk = await api("config/check", draft);
    if (chk.reasons?.length && !status.lock.unlocked) {
      modal(`<h2>This needs an unlock</h2><p>These changes loosen protection:</p><ul>${chk.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
        <p class="muted">Stricter changes save straight away. To loosen, unlock first (partner password or time lock), or discard.</p>
        <div class="row end"><button class="btn ghost" data-close>Close</button><button class="btn" id="mLock">Go to Lock &amp; unlock</button></div>`);
      $("#mLock").onclick = () => { closeModal(); showTab("lock"); };
      return;
    }
    cfg = await api("config", draft);
    draft = clone(cfg); renderAll(); changed(); toast("Saved");
  } catch (err) { toast(err.message, true); }
};

// ---------- test ----------
$("#testForm").onsubmit = async (e) => {
  e.preventDefault();
  const out = $("#testResult");
  try {
    const r = await api("test", { domain: $("#testInput").value });
    const why = [r.reason, r.category && r.category !== "keyword" ? labelOf(r.category) : "", r.match && r.match !== r.domain ? `(${r.match})` : ""].filter(Boolean).join(" · ");
    out.className = "state " + (r.result === "blocked" ? "blocked" : "allowed");
    out.textContent = r.result === "blocked" ? `${r.domain} is blocked — ${why}` :
      r.result === "safesearch" ? `${r.domain} is allowed with SafeSearch forced (→ ${r.target})` : `${r.domain} is allowed${r.reason ? " — " + r.reason : ""}`;
  } catch (err) { out.className = "state blocked"; out.textContent = err.message; }
};
const EXTRA_LABELS = { keyword: "Keyword in name", "Your block list": "Your block list", "Focus mode": "Focus mode", "Outside allowed hours": "Outside allowed hours" };
function labelOf(k) { return meta?.categories.find((c) => c.key === k)?.label || EXTRA_LABELS[k] || k; }

// ---------- activity ----------
async function loadActivity() {
  try {
    const [log, tam] = await Promise.all([api("log"), api("tamper")]);
    $("#logBody").innerHTML = (log || []).map((e) => `<tr><td>${new Date(e.time).toLocaleString()}</td><td>${esc(e.domain)}</td>
      <td><span class="tag">${esc(e.category === "keyword" ? "Keyword" : e.category ? labelOf(e.category) : e.reason)}</span>${e.match && e.category === "keyword" ? ` <small class="muted">“${esc(e.match)}”</small>` : ""}</td></tr>`).join("")
      || `<tr><td colspan="3" class="muted">Nothing blocked yet.</td></tr>`;
    $("#tamperList").innerHTML = (tam || []).slice().reverse().map((t) => `<li>${esc(t)}</li>`).join("") || `<li style="background:var(--mint)">None. 👍</li>`;
  } catch { }
}

// ---------- setup wizard ----------
function openSetup() {
  setupShown = true;
  $("#setup").classList.add("show");
  $("#setupLeft").textContent = fmtDur(status.lock.setupSec);
  let lvl = "default";
  const draw = () => renderLevels($("#setupLevels"), lvl, (l) => { lvl = l; draw(); });
  draw();
  const go = (n) => {
    setupStep = n;
    $$("#setup .step").forEach((s) => s.classList.toggle("on", +s.dataset.step === n));
    $$("#setupSteps i").forEach((i, k) => i.classList.toggle("on", k <= n));
  };
  $$("#setup [data-next]").forEach((b) => b.onclick = () => go(setupStep + 1));
  $$("#setup [data-back]").forEach((b) => b.onclick = () => go(setupStep - 1));
  $("#setupKeyNext").onclick = async () => {
    const pw = $("#setupPartnerPw").value, pw2 = $("#setupPartnerPw2").value;
    $("#setupErr").textContent = "";
    if (pw || pw2) {
      if (pw !== pw2) { $("#setupErr").textContent = "The partner passwords don't match."; return; }
      try { await api("partner", { name: $("#setupPartnerName").value, password: pw }); }
      catch (err) { $("#setupErr").textContent = err.message; return; }
      $("#setupPartnerPw").value = $("#setupPartnerPw2").value = "";
    }
    go(3);
  };
  $("#setupFinish").onclick = async () => {
    const btn = $("#setupFinish"); btn.disabled = true; $("#setupErr3").textContent = "";
    try {
      const next = clone(cfg);
      next.categories = [...meta.levels[lvl]];
      if ($("#setupRisky").checked && !next.categories.includes("risky-social")) next.categories.push("risky-social");
      next.timeLockHours = +$("#setupTL").value;
      cfg = await api("config", next); draft = clone(cfg);
      if ($("#setupLockdown").checked) {
        try { const r = await api("lockdown", {}); toast(`${r.user} is now a standard user. Sign out and back in.`); }
        catch (err) { $("#setupErr3").textContent = "Admin lock-down failed: " + err.message + " — you can retry later from Lock & unlock."; btn.disabled = false; btn.textContent = "Finish anyway"; btn.onclick = finish; return; }
      }
      await finish();
    } catch (err) { $("#setupErr3").textContent = err.message; btn.disabled = false; }
  };
  async function finish() {
    await api("setup/finish", {});
    $("#setup").classList.remove("show");
    renderAll(); refreshStatus(); toast("Locked in. Stay steadfast.");
  }
  go(0);
}

// ---------- boot ----------
function renderAll() { renderFilter(); renderSchedule(); }
async function boot() {
  meta = await api("categories");
  cfg = await api("config");
  draft = clone(cfg);
  renderAll();
  await refreshStatus();
  setInterval(refreshStatus, 2000);
  setInterval(() => { if ($("#tab-activity").classList.contains("on")) loadActivity(); }, 5000);
}
window.addEventListener("beforeunload", (e) => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } });
boot().catch((e) => { document.body.insertAdjacentHTML("afterbegin", `<p class="err" style="padding:20px">Can't reach the filter: ${esc(e.message)}</p>`); });
