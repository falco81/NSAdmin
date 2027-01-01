// History: what every change did, record by record, and the way back.
import { html, useState, useEffect, Ico, Btn, Type, In, Seg, Check, Layer, Empty, Note, State, Diff, Load, useApi, toast, fail, copy } from "./ui.js";
import { t, dt, lang, ago } from "./i18n.js";
import { S, api, can, refresh, set } from "./state.js";
import { openReview } from "./review.js";
import { Objections, Sure, isSure, sureOf, lastAsk } from "./cloud.js";

const SRC = () => ({ ui: t("web"), manual: t("files"), import: t("import"), restore: t("restore") }), SICO = { ui: "pencil", restore: "undo-2", import: "upload", manual: "terminal" };
/** Changes of public domains come from Webglobe, not from files. */
const pub = c => c.versions[0]?.kind === "cloud", src = c => pub(c) && c.source === "manual" ? "Webglobe" : SRC()[c.source], sico = c => pub(c) && c.source === "manual" ? "cloud" : SICO[c.source] || "pencil";
const fbase = p => p.startsWith("webglobe:") ? p.slice(9) : p.split("/").pop(), bare = s => (s || "").replace(/\.$/, "");
const OP = () => ({ new: ["plus", t("added")], mod: ["pencil", t("changed")], del: ["trash-2", t("deleted")] });
const SOA = () => [t("Primary server"), t("Contact e-mail"), t("Serial"), "Refresh", "Retry", "Expire", "Minimum"];
/** Messages written by the application itself; notes of people stay as they are. */
const said = m => { const x = (m || "").match(/^(undid change|returned to change|restored version) #(\d+)( partly)?$/); return !x ? m : x[1] === "undid change" ? x[3] ? t("Part of change {n} undone", { n: x[2] }) : t("Change {n} undone", { n: x[2] }) : x[1] === "returned to change" ? t("Return to the state after change {n}", { n: x[2] }) : t("Older version of one file restored"); };
const list = v => v.detail?.items || [], all = c => c.versions.flatMap(list);
const title = c => {
  if (c.message) return said(c.message);
  const names = [...new Set(all(c).filter(i => i.fqdn && !["PTR", "SOA"].includes(i.rtype)).map(i => bare(i.fqdn)))], ptr = [...new Set(all(c).filter(i => i.ip).map(i => i.ip))];
  const conf = all(c).filter(i => i.key).map(i => i.where[0] || i.text.split(/[\s{;]/).filter(Boolean).slice(0, 2).join(" ").replace(/"/g, "")), l = names.length ? names : ptr.length ? ptr : conf.length ? [...new Set(conf)] : c.versions.map(v => v.detail?.zone || fbase(v.path));
  return l.length > 3 ? t("{f} and {n} more", { f: l.slice(0, 2).join(", "), n: l.length - 2 }) : l.join(", ");
};
const Counts = ({ c }) => { const n = { new: 0, mod: 0, del: 0 }; all(c).forEach(i => n[i.op]++); return Object.entries(OP()).filter(([k]) => n[k]).map(([k, [i, w]]) => html`<span class=${"wb " + k} title=${w}><${Ico} n=${i}/>${n[k]} ${w}</span>`); };

const Was = ({ a, b }) => html`<s class="hwas">${a}</s> <span class="faint">→</span> <span class="hnow">${b}</span>`;
function Rec({ i }) {
  const w = i.was || {}, n = bare(i.fqdn), extra = [];
  if ("ttl" in w) extra.push(html`<span>TTL <${Was} a=${w.ttl || t("default")} b=${i.ttl || t("default")}/></span>`);
  if ("comment" in w) extra.push(html`<span>${t("comment")} <${Was} a=${w.comment || t("none")} b=${i.comment || t("none")}/></span>`); else if (i.comment) extra.push(html`<span>; ${i.comment}</span>`);
  let val = "rdata" in w ? html`<${Was} a=${w.rdata} b=${i.rdata}/>` : i.rdata;
  if (i.rtype === "SOA" && w.rdata) { const a = w.rdata.split(/\s+/), b = i.rdata.split(/\s+/); val = SOA().map((l, k) => k !== 2 && a[k] !== b[k] ? html`<span class="hpart">${l} <${Was} a=${a[k]} b=${b[k]}/></span>` : null); }
  return html`<b class="mono yhn">${"fqdn" in w ? html`<${Was} a=${i.rtype === "PTR" ? bare(w.fqdn) : bare(w.fqdn)} b=${i.ip || n}/>` : i.ip || n}</b>${i.rtype === "$TTL" ? html`<span class="tag">${t("Default TTL")}</span>` : html`<${Type} v=${i.rtype}/>`}<span class="mono yhv">${val}</span>${extra.length ? html`<span class="small dim yhx">${extra}</span>` : null}`;
}
const Stmt = ({ i }) => html`<div class="yhs">${i.where.length ? html`<p class="small dim">${i.where.join(" › ")}</p>` : null}${i.was ? html`<pre class="hwas">${i.was}</pre>` : null}<pre class=${i.op === "del" ? "hwas" : "hnow"}>${i.text}</pre></div>`;
/** Changed records or statements of one file. With `sel` every line has a checkbox. */
function Items({ v, max, sel, pick }) {
  const l = list(v), d = v.detail || {};
  return html`${l.slice(0, max).map((i, n) => { const body = i.key ? html`<${Stmt} i=${i}/>` : html`<div class="yhr"><${Rec} i=${i}/></div>`, [ic, w] = OP()[i.op];
      return html`<div class=${"yhi " + i.op} key=${n}>${sel && html`<input type="checkbox" checked=${sel.has(n)} aria-label=${`${w} ${i.fqdn || i.key} ${i.rtype || ""}`} onChange=${() => pick(n)}/>`}<span class="yhop" title=${w}><${Ico} n=${ic}/><span class="sr">${w}</span></span>${body}</div>`; })}
    ${"first" in d ? html`<p class="hnote">${v.kind === "conf" ? t("The file was loaded for the first time.") : t("New zone. Records: {n}", { n: d.first })}</p>` : "last" in d ? html`<p class="hnote bad">${v.kind === "conf" ? t("The file is no longer used.") : t("Zone removed. Records: {n}", { n: d.last })}</p>` : null}
    ${d.layout ? html`<p class="hnote">${l.length ? t("Comments and layout also changed.") : t("Only comments, layout or the serial changed.")}</p>` : !l.length && !("first" in d) && !("last" in d) ? html`<p class="hnote">${t("Only comments, layout or the serial changed.")}</p>` : null}${d.more ? html`<p class="hnote">${t("{n} more", { n: d.more })}</p>` : null}`;
}
const FileHead = ({ v, show, children }) => html`<div class="yhf">${children}<${Ico} n=${v.kind === "conf" ? "settings" : v.kind === "cloud" ? "cloud" : /\.arpa\.?$/.test(v.detail?.zone || "") ? "undo-2" : "globe"} cls="faint"/>${v.zone_id ? html`<a class="plain cut" href=${"/zones/" + v.zone_id}>${v.detail?.zone || fbase(v.path)}</a>` : html`<b class="cut">${v.detail?.zone || fbase(v.path)}</b>`}${v.kind === "cloud" ? html`<span class="tag pubt">${t("public")}</span>` : null}${v.detail?.serial && v.detail.serial[0] !== v.detail.serial[1] ? html`<span class="small faint num" title=${t("Serial")}>${v.detail.serial.join(" → ")}</span>` : null}${show && html`<button type="button" class="btn quiet s" onClick=${show}><${Ico} n="file-text"/>${v.kind === "cloud" ? t("Comparison") : fbase(v.path)}</button>`}</div>`;

function Change({ c, path, latest, show, open }) {
  const [more, sm] = useState(!!open), vs = path ? c.versions.filter(v => v.path === path) : c.versions, rest = c.versions.length - vs.length, total = vs.reduce((n, v) => n + Math.max(1, list(v).length), 0), lim = 6; let left = more ? 1e9 : lim;
  return html`<article class="yhc" id=${"c" + c.id}><div class="yhh"><span class=${"yhd " + c.source}><${Ico} n=${sico(c)}/></span><div class="grow"><h3>${title(c)}</h3><p class="small dim"><time title=${dt(c.created)}>${new Date(c.created).toLocaleTimeString(lang(), { hour: "2-digit", minute: "2-digit" })}</time> · ${c.user} · ${src(c)} · #${c.id}</p></div><div class="row wrap hcount"><${Counts} c=${{ versions: vs }}/></div>
      ${can("editor") && c.undo && html`<div class="row yhact"><${Btn} cls="s" icon="undo-2" onClick=${() => set({ undo: { c, k: Date.now() } })}>${t("Undo")}</${Btn}>${can("admin") && c.id !== latest && html`<${Btn} cls="s sq" kind="quiet" icon="history" label=${t("Return to this point")} onClick=${() => set({ undo: { c, back: true, k: Date.now() } })}/>`}</div>`}</div>
    <div class="yhb">${vs.map(v => { if (left <= 0) return null; const n = left; left -= Math.max(1, list(v).length); return html`<div key=${v.id}><${FileHead} v=${v} show=${() => show(v)}/><${Items} v=${v} max=${n}/></div>`; })}
      ${total > lim ? html`<${Btn} kind="quiet" cls="s" icon=${more ? "chevron-down" : "chevron-right"} onClick=${() => sm(!more)}>${more ? t("Show less") : t("{n} more", { n: total - lim })}</${Btn}>` : null}${rest ? html`<a class="small" href=${"/history/" + c.id}>${t("Other files changed at the same time: {n}", { n: rest })}</a>` : null}</div></article>`;
}
const day = s => { const d = new Date(s), n = new Date(), y = new Date(n - 864e5); return d.toDateString() === n.toDateString() ? t("Today") : d.toDateString() === y.toDateString() ? t("Yesterday") : d.toLocaleDateString(lang(), { weekday: "long", day: "numeric", month: "long", year: d.getFullYear() === n.getFullYear() ? undefined : "numeric" }); };

export function History({ path, open }) {
  const [l, sl] = useState(null), [more, sm] = useState(true), [v, sv] = useState(null), [q, sq] = useState(""), [src, ss] = useState(""), [latest, sn] = useState(0);
  const load = async (b, live = () => true) => { try { const r = open ? { changes: [await api("/history/" + open)], latest: 0 } : await api("/history?" + new URLSearchParams({ path: path || "", before: b || 0, q, source: src })); if (!live()) return; sl(o => b ? [...o, ...r.changes] : r.changes); sm(!open && r.changes.length === 30); sn(r.latest); } catch (e) { if (live()) { fail(e); sl(o => o || []); } } };
  useEffect(() => { let on = true; const k = setTimeout(() => load(0, () => on), q ? 250 : 0); return () => { on = false; clearTimeout(k); }; }, [path, open, q, src, S.rev]);
  const show = x => api("/versions/" + x.id).then(sv, fail); let last = "";
  return html`${!path && html`<div class="head"><div><h1>${t("History")}</h1><p>${t("Every change made here or in the files, with the option to go back.")}</p></div>${open && html`<a class="btn" href="/history"><${Ico} n="list"/>${t("Whole history")}</a>`}</div>`}
    ${!open && html`<div class="row wrap yhq"><div class="grow"><${In} v=${q} set=${sq} type="search" placeholder=${t("Find a name, address, user or note")} aria-label=${t("Find a name, address, user or note")}/></div><${Seg} v=${src} set=${ss} label=${t("Made in")} opts=${[["", t("All")], ["ui", t("Web")], ["manual", t("Files")], ["restore", t("Restores")]]}/></div>`}
    ${!l ? html`<${Load}/>` : html`<div class="yhl">${l.map(c => { const d = day(c.created), h = d !== last; last = d; return html`${h && html`<h2 class="hday" key=${"d" + d}>${d}</h2>`}<${Change} key=${c.id} c=${c} path=${path} latest=${latest} show=${show} open=${open}/>`; })}${!l.length && html`<div class="panel"><${Empty}>${q || src ? t("Nothing matches.") : t("No changes yet.")}</${Empty}></div>`}</div>${more && l.length ? html`<div><${Btn} onClick=${() => load(l[l.length - 1].id)}>${t("Show older")}</${Btn}></div>` : null}`}
  ${v && html`<${Layer} title=${fbase(v.path)} width=${920} close=${() => sv(null)} foot=${html`<span class="grow">${v.user}, ${dt(v.created)}</span><${Btn} icon="copy" onClick=${() => copy(v.text)}>${t("Copy whole file")}</${Btn}>${v.restorable && !v.current && can(v.kind === "conf" ? "admin" : "editor") && html`<${Btn} kind="primary" icon="undo-2" onClick=${() => { const x = v; sv(null); openReview({ title: t("Go back to the version from {d}", { d: dt(x.created) }), url: `/versions/${x.id}/restore`, request: {}, done: refresh }); }}>${t("Go back to this version")}</${Btn}>`}${v.current && html`<span class="tag good">${t("current version")}</span>`}`}>${v.message && html`<p>${said(v.message)}</p>`}<${Diff} text=${v.diff}/></${Layer}>`}`;
}
/** One line for the overview. */
export const ChangeRow = ({ c }) => html`<a class="item" style="text-decoration:none;color:inherit" href=${"/history/" + c.id}><${Ico} n=${sico(c)} cls="faint"/><div class="grow"><p class="cut">${title(c)}</p><p class="small faint">${c.user}, ${src(c)}, ${ago(c.created)}</p></div><div class="row"><${Counts} c=${c}/></div></a>`;

const WHY = () => ({ exists: t("is there again"), gone: t("is no longer there"), changed: t("was changed again later"), locked: t("cannot be changed here") });
/** The dialog that takes a change back. `o.back` returns everything newer than the change. */
export function Undo({ o, close }) {
  const { c, back } = o, cloud = pub(c), [sel, ss] = useState(() => new Map(c.versions.map(v => [v.id, new Set(list(v).length ? list(v).map((_, n) => n) : [-1])]))), [p, sp] = useState(null), [err, se] = useState(""), [busy, sb] = useState(false), [sure, su] = useState({});
  const size = v => Math.max(1, list(v).length), total = c.versions.reduce((n, v) => n + size(v), 0), n = [...sel.values()].reduce((k, x) => k + x.size, 0), whole = n === total && can("admin");
  const body = () => back ? { back: true } : whole ? {} : { only: Object.fromEntries([...sel].filter(([, x]) => x.size).map(([k, x]) => [k, [...x].filter(i => i >= 0)])) };
  const put = (id, x) => ss(m => new Map(m).set(id, x));
  useEffect(() => { let on = true; sp(null); se(""); su({}); if (!back && !n) return; const k = setTimeout(() => api(`/history/${c.id}/undo`, { ...body(), preview: true }).then(r => on && sp(r), e => on && se(e.message)), 200); return () => { on = false; clearTimeout(k); }; }, [sel]);
  const run = async () => { if (p.bulk && !await lastAsk([p])) return; sb(true); se(""); try { const r = await api(`/history/${c.id}/undo`, { ...body(), sure: sureOf(p, sure) }); close(); refresh(); published(r, cloud ? back ? t("Returned. Webglobe has the earlier records.") : t("Undone. Webglobe has the earlier records.") : back ? t("Returned. BIND is using the earlier data.") : t("Undone. BIND is using the earlier data.")); } catch (e) { se(e.message); sb(false); } };
  const files = p ? [...p.files.map(f => f.path), ...(p.delete || [])] : [], nothing = p && !files.length, bad = p ? [...p.checks.filter(x => !x.ok), ...(p.stop || [])] : [];
  return html`<${Layer} cls="yhu" title=${back ? t("Return to this point?") : t("Undo this change?")} width=${780} close=${close} foot=${html`<span class="grow small dim">${!p && !err && n ? t("Checking") : ""}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" icon=${back ? "history" : "undo-2"} disabled=${!p || busy || nothing || bad.length || !isSure(p, sure)} onClick=${run}>${busy ? t("Publishing") : back ? t("Return and publish") : whole || n === total ? t("Undo and publish") : t("Undo selected ({n})", { n })}</${Btn}>`}>
    <div class="hwho"><span class=${"yhd " + c.source}><${Ico} n=${sico(c)}/></span><div class="grow"><b>${title(c)}</b><p class="small dim">${dt(c.created)} · ${c.user} · ${src(c)} · #${c.id}</p></div></div>
    ${back ? html`<p>${cloud ? t("The public records of this domain return to the state right after this change. The newer changes stay in the history, so you can go forward again.") : t("All DNS files return to the state right after this change. The newer changes stay in the history, so you can go forward again.")}</p>${p && html`<div class="row wrap"><span class="tag warn">${t("Newer changes: {n}", { n: p.newer })}</span>${files.map(f => html`<span class="tag mono">${fbase(f)}</span>`)}</div>`}`
      : html`<p class="dim">${t("Only what is ticked is taken back. Everything that was changed later stays.")}</p>${c.versions.map(v => { const s = sel.get(v.id), full = s.size === size(v), ids = list(v).length ? list(v).map((_, i) => i) : [-1];
        return html`<div class="yhub" key=${v.id}><${FileHead} v=${v}><input type="checkbox" checked=${full} indeterminate=${s.size > 0 && !full} aria-label=${v.detail?.zone || fbase(v.path)} onChange=${() => put(v.id, new Set(full ? [] : ids))}/></${FileHead}><${Items} v=${v} sel=${s} pick=${i => { const x = new Set(s); x.has(i) ? x.delete(i) : x.add(i); put(v.id, x); }}/></div>`; })}`}
    ${err && html`<${Note} kind="bad"><p style="white-space:pre-wrap">${err}</p></${Note}>`}
    ${nothing && html`<${Note}><p>${t("There is nothing to take back, it is already so.")}</p></${Note}>`}
    ${p?.notes?.length ? html`<${Note}><p><b>${t("Left as it is now:")}</b></p><ul class="hleft">${p.notes.slice(0, 12).map(x => html`<li><span class="mono">${x.text}</span> ${WHY()[x.code]}</li>`)}</ul>${p.notes.length > 12 ? html`<p class="small">${t("{n} more", { n: p.notes.length - 12 })}</p>` : null}</${Note}>` : null}
    ${cloud && p ? html`<${Sure} p=${p} v=${sure} set=${su}/><${Objections} p=${p}/>` : null}${bad.filter(x => x.lines).map(x => html`<${Note} kind="bad"><p><b>${t("BIND would refuse {x}", { x: x.name })}</b></p><pre class="small" style="white-space:pre-wrap">${x.lines.join("\n")}</pre></${Note}>`)}
    ${p && !nothing && html`<details class="hdet"><summary>${cloud ? t("Exact changes") : t("Exact changes in the files")}</summary>${p.files.map(f => html`<div class="stack-s" key=${f.path}><b class="mono small">${f.path}</b><${Diff} text=${f.diff}/></div>`)}${(p.delete || []).map(f => html`<p class="bad">${t("Deletes the file {f}", { f })}</p>`)}</details>`}</${Layer}>`;
}
/** Says that something was published and offers to take it back at once. */
export function published(r, text) {
  if (r.reload?.ok === false) return toast(t("Files were saved, but BIND did not reload them:") + "\n" + r.reload.output, "bad");
  if (r.unseen) return toast(t("Written, but Webglobe does not answer now. Read the domain again and check it."), "bad");
  if (r.differs) return toast(t("Written, but Webglobe now shows something else than was sent. Check the records of the domain."), "bad");
  toast(text || t("Published. BIND is using the new data."), "good", r.change && can("editor") && { label: t("Undo"), run: () => api("/history/" + r.change).then(c => set({ undo: { c, k: Date.now() } }), fail) });
}
