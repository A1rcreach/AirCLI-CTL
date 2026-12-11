"use strict";
const $ = (id) => document.getElementById(id);
async function api(path, body) {
  const opt = body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json", "X-Airctl-UI": "1"}, body: JSON.stringify(body)};
  const r = await fetch(path, opt);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
async function count() {
  try { $("count").textContent = (await api("/api/count")).unread; } catch (e) { $("err").textContent = e.message; }
}
async function load() {
  $("err").textContent = "";
  const q = new URLSearchParams({unread: $("view").value, topic: $("topic").value, severity: $("severity").value});
  try {
    const r = await api("/api/list?" + q);
    const list = $("list");
    list.replaceChildren();
    for (const n of r.notifications) {
      const d = el("div", "n " + n.severity + (n.read ? " read" : " unread"));
      const b = el("button", "", n.read ? "Mark unread" : "Mark read");
      b.onclick = async () => { await api(n.read ? "/api/unread" : "/api/read", {ids: [n.id]}); load(); count(); };
      d.append(b, el("div", "meta", `#${n.id} · ${n.topic} · ${n.subject} · ${new Date(n.last_at * 1000).toLocaleString()}${n.count > 1 ? " · ×" + n.count : ""}`),
        el("div", "title", n.title), el("div", "body", n.body));
      list.append(d);
    }
    if (!r.notifications.length) list.append(el("p", "meta", "Nothing here."));
  } catch (e) { $("err").textContent = e.message; }
}
$("refresh").onclick = () => { load(); count(); };
$("view").onchange = load; $("severity").onchange = load; $("topic").onchange = load;
$("allread").onclick = async () => { await api("/api/read", {all: true}); load(); count(); };
load(); count(); setInterval(count, 20000);
