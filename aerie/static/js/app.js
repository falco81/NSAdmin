import { html, render } from "../vendor/preact-htm.js";
import { useState, useEffect, useLayoutEffect, useRef, Ico, Btn, Type, Field, Layer, Toasts, Confirm, Diff, Note, Seg, Load, toast, fail, confirm } from "./ui.js";
import { t, tn, lang, setLang } from "./i18n.js";
import { S, api, set, subscribe, go, loc, can, refresh, checkDrift, draftCount, clearDraft, draftRequest, draftZones, zoneById, loadZone } from "./state.js";
import { Editor, openEditor } from "./editor.js";
import { Review, openReview } from "./review.js";
import { ConfigPage } from "./conf.js";
import { Statistics } from "./stats.js";
import { HostSheet } from "./host.js";
import { Network } from "./network.js";
import { Addresses } from "./map.js";
import { Ipam } from "./ipam.js";
import { Backups } from "./remote.js";
import { DeleteRecords } from "./remove.js";
import { Wait, revOf, searchNow } from "./pending.js";
import { History, Undo } from "./history.js";
import { Push, openPush } from "./cloud.js";
import { displayRecs, Overview, Zones, ZonePage, Health, Tools, Admin } from "./views.js";

const theme = () => document.documentElement.dataset.theme;
const store = (k, v) => { try { localStorage[k] = v; } catch { /* storage blocked */ } };
const pref = o => { if (S.me) { S.me.prefs = { ...S.me.prefs, ...o }; api("/me", { prefs: S.me.prefs }).catch(() => { }); } };
const setTheme = v => { document.documentElement.dataset.theme = v; store("theme", v); pref({ theme: v }); set({}); };
const chooseLang = v => { setLang(v); store("lang", v); pref({ lang: v }); set({}); };
const LangSwitch = () => html`<${Seg} v=${lang()} set=${chooseLang} label=${t("Language")} opts=${[["en", "EN"], ["cs", "CZ"]]}/>`;

function Sky() { // names falling into address cells: the same grid as the address map
  const c = []; let r = 7; const rnd = () => (r = r * 16807 % 2147483647) / 2147483647;
  for (let y = 0; y < 34; y++) for (let x = 0; x < 64; x++) { const k = rnd(); c.push(html`<rect x=${x * 24 + 3} y=${y * 24 + 3} width="18" height="18" rx="4" class=${k > .955 ? "cell1" : k > .93 ? "cell2" : "cell0"} opacity=${k > .93 ? .5 : .55}/>`); }
  return html`<svg class="sky" viewBox="0 0 1536 816" preserveAspectRatio="xMidYMid slice" aria-hidden="true">${c}</svg>`;
}
function Login() {
  const [n, sn] = useState(""), [p, sp] = useState(""), [e, se] = useState(""), [b, sb] = useState(false);
  const go1 = async ev => { ev.preventDefault(); sb(true); se(""); try { const m = await api("/login", { name: n, password: p }); start(m); } catch (x) { se(x.message); sb(false); } };
  return html`<div class="login"><${Sky}/><div class="lang"><${LangSwitch}/></div><form onSubmit=${go1}><div class="brand" style="padding:0"><img src="/static/icon.svg" alt=""/>Aerie</div><p class="dim">${t("DNS management for {h}", { h: location.hostname })}</p>
    <${Field} label=${t("Name")}><input class="in" name="username" autocomplete="username" autofocus value=${n} onInput=${x => sn(x.target.value)}/></${Field}><${Field} label=${t("Password")} error=${e}><input class="in" type="password" name="password" autocomplete="current-password" value=${p} onInput=${x => sp(x.target.value)}/></${Field}><${Btn} type="submit" kind="primary" disabled=${b || !n || !p}>${t("Sign in")}</${Btn}></form></div>`;
}
function Palette({ close }) {
  const [q, sq] = useState(""), [r, sr] = useState([]), [i, si] = useState(0), ref = useRef();
  const pages = [["/", t("Overview")], ["/zones", t("Zones")], ["/addresses", t("Addresses")], ["/ipam", t("IP plan")], ["/network", t("Network")], ["/statistics", t("Statistics")], ["/health", t("Zone check")], ["/config", t("Server configuration")], ["/tools", t("Tools")], ["/history", t("History")], ...(can("admin") ? [["/backups", t("Backups")]] : []), ["/settings", t("Settings")]];
  useEffect(() => { si(0); if (q.trim().length < 2) { sr([]); return; } const h = setTimeout(() => api("/search?q=" + encodeURIComponent(q)).then(d => sr(d.results), () => { }), 130); return () => clearTimeout(h); }, [q]);
  const l = [...[...S.zones, ...S.cloud.zones].filter(z => q && !z.builtin && z.name.includes(q.toLowerCase())).slice(0, 5).map(z => ({ a: "/zones/" + z.id, k: z.cloud ? t("public") : t("zone"), n: z.name, v: z.cloud ? "Webglobe" : z.file })), ...pages.filter(p => !q || p[1].toLowerCase().includes(q.toLowerCase())).map(p => ({ a: p[0], k: t("page"), n: p[1], v: "" })), ...searchNow(q, r).map(x => ({ rec: x, n: x.rtype === "PTR" && revOf(x.fqdn) || x.fqdn.replace(/\.$/, ""), v: x.rdata }))];
  const pick = async x => { close(); if (!x) return; if (x.rec) { go("/zones/" + x.rec.zone_id); if (can("editor") && x.rec.wait !== "del") { const z = await loadZone(x.rec.zone_id), { out, add } = displayRecs(z, z.items || []), it = x.rec.key ? add.find(y => y.key === x.rec.key) : out.find(y => y.id === x.rec.id); if (it && !it.locked && z.editable) openEditor({ zone: z, item: it }); } } else go(x.a); };
  useEffect(() => { ref.current?.querySelector(".on")?.scrollIntoView({ block: "nearest" }); }, [i]);
  return html`<${Layer} close=${close} cls="palette" width=${720}><input class="in" placeholder=${t("Find a record, address, zone or page")} aria-label=${t("Search")} value=${q} onInput=${e => sq(e.target.value)} onKeyDown=${e => { if (e.key === "ArrowDown") { e.preventDefault(); si(Math.min(i + 1, l.length - 1)); } if (e.key === "ArrowUp") { e.preventDefault(); si(Math.max(0, i - 1)); } if (e.key === "Enter") { e.preventDefault(); pick(l[i]); } }}/>
    <ul ref=${ref} role="listbox">${l.map((x, k) => html`<li role="option" aria-selected=${String(k === i)}><a class=${(k === i ? "on" : "") + (x.rec?.wait ? " wt-" + x.rec.wait : "")} onMouseMove=${() => k !== i && si(k)} onClick=${() => pick(x)}>${x.rec ? html`<${Type} v=${x.rec.rtype}/>` : html`<span class="faint small">${x.k}</span>`}<span class=${"cut " + (x.rec ? "mono nmx" : "")} title=${x.rec ? x.rec.fqdn : ""}>${x.n}</span><span class="row pv"><span class="cut dim mono small nmx">${x.v}${x.rec?.was ? html` <s>${x.rec.was.rdata !== x.v ? x.rec.was.rdata : x.rec.was.fqdn.replace(/\.$/, "")}</s>` : ""}</span>${x.rec?.cloud ? html`<span class="tag pubt">${t("public")}</span>` : null}${x.rec?.wait && html`<${Wait} w=${x.rec.wait}/>`}</span></a></li>`)}${!l.length && html`<li class="empty">${t("Nothing matches.")}</li>`}</ul></${Layer}>`;
}
function Drift({ close }) {
  const [d, sd] = useState(null), [b, sb] = useState(false); useEffect(() => { api("/drift?full=1").then(x => sd(x.drift), fail); }, []);
  const run = async keep => { if (keep === "db" && !await confirm({ title: t("Discard the edits made in the files?"), text: t("The files will be written again from the database. The discarded text stays in the history."), yes: t("Discard the edits"), danger: true })) return; sb(true); try { await api("/drift", { keep, paths: d.map(x => x.path) }); toast(keep === "disk" ? t("Changes from the files were loaded") : t("Files were written from the database")); close(); await refresh(); } catch (e) { fail(e); sb(false); } };
  return html`<${Layer} title=${t("Files were edited on the server")} width=${920} close=${close} foot=${html`<span class="grow">${t("Loading does not raise serials. The script /var/named/update does both.")}</span>${can("admin") && html`<${Btn} kind="danger" disabled=${b || !d} onClick=${() => run("db")}>${t("Discard the edits")}</${Btn}>`}<${Btn} kind="primary" disabled=${b || !d} onClick=${() => run("disk")}>${t("Load changes from files")}</${Btn}>`}>${!d ? html`<${Load}/>` : d.map(x => html`<div class="stack-s"><b class="mono">${x.path}</b>${x.state === "missing" ? html`<p class="bad">${t("The file is gone or no longer used.")}</p>` : x.diff ? html`<${Diff} text=${x.diff}/>` : null}</div>`)}</${Layer}>`;
}
const NAV = () => [["", "house", t("Overview")], ["zones", "globe", t("Zones")], ["addresses", "grid-3x3", t("Addresses")], ["ipam", "layers", t("IP plan")], ["network", "network", t("Network")], can("editor") && ["statistics", "chart-column", t("Statistics")], ["health", "stethoscope", t("Zone check")], null, can("admin") && ["config", "settings", t("Server configuration")], ["tools", "wrench", t("Tools")], ["history", "history", t("History")], can("admin") && ["backups", "database", t("Backups")], ["settings", "users", t("Settings")]];
/** One line about the waiting changes. Local zones and public domains are published separately. */
function Drafted({ ids, pub }) {
  const n = ids.reduce((k, i) => k + S.draft[i].length, 0); if (!n) return null;
  const drop = async () => await confirm({ title: t("Discard all unpublished changes?"), text: tn(n, "change"), yes: t("Discard"), danger: true }) && (pub ? ids.forEach(clearDraft) : clearDraft());
  return html`<div class="tl"><${Ico} n=${pub ? "cloud" : "pencil"}/><div class="grow"><b>${tn(n, "change")}</b> ${pub ? html`<span class="tag pubt">${t("public")}</span>` : null} <span class="dim">${t("not published yet")}, ${ids.slice(0, 3).map((k, i) => html`${i ? ", " : ""}<a href=${"/zones/" + k}>${zoneById(k)?.name || k}</a>`)}${ids.length > 3 && ` ${t("and {n} more", { n: ids.length - 3 })}`}</span></div><${Btn} onClick=${drop}>${t("Discard")}</${Btn}><${Btn} kind="primary" onClick=${() => pub ? openPush(ids) : openReview({ request: draftRequest(), done: () => { clearDraft(); refresh(); } })}>${t("Review and publish")}</${Btn}></div>`;
}
function App() {
  const [, tick] = useState(0); useLayoutEffect(() => subscribe(() => tick(x => x + 1)), []);
  const { p, q } = loc(), [dr, sdr] = useState(false);
  useEffect(() => { const k = e => { if (!S.me) return; if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" || e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) && !document.querySelector("[data-layer]")) { e.preventDefault(); set({ palette: true }); } }; document.addEventListener("keydown", k); const i = setInterval(() => S.me && !document.hidden && checkDrift(), 30000); return () => { document.removeEventListener("keydown", k); clearInterval(i); }; }, []);
  const n = draftCount(); useEffect(() => { const f = e => { e.preventDefault(); }; if (n) addEventListener("beforeunload", f); return () => removeEventListener("beforeunload", f); }, [n > 0]);
  const zn = p[0] === "zones" && p[1] && zoneById(p[1])?.name; document.title = (zn || NAV().find(x => x && x[0] === (p[0] || ""))?.[2] || "") + " | Aerie";
  if (S.me === null) return html`<${Login}/><${Toasts}/>`; if (S.me === false) return html`<${Load}/>`;
  const page = !p[0] ? html`<${Overview}/>` : p[0] === "zones" ? p[1] ? html`<${ZonePage} id=${p[1]} q=${q} key=${p[1]}/>` : html`<${Zones} q=${q}/>` : p[0] === "addresses" ? html`<${Addresses} net=${p[1]} at=${q.at}/>` : p[0] === "ipam" ? html`<${Ipam} q=${q}/>` : p[0] === "network" || p[0] === "dhcp" ? html`<${Network} q=${q}/>` : p[0] === "statistics" && can("editor") ? html`<${Statistics} q=${q}/>` : p[0] === "health" ? html`<${Health}/>` : p[0] === "config" && can("admin") ? html`<${ConfigPage} tab=${q.tab} setTab=${k => go("/config?tab=" + k, true)}/>` : p[0] === "tools" ? html`<${Tools} q=${q}/>` : p[0] === "history" ? html`<${History} open=${p[1]} key=${p[1]}/>` : p[0] === "backups" && can("admin") ? html`<${Backups}/>` : p[0] === "settings" ? html`<${Admin} q=${q}/>` : html`<div class="empty"><h1>${t("This page does not exist")}</h1><a href="/">${t("Go to the overview")}</a></div>`;
  return html`<div class="shell"><nav class=${"side" + (S.menu ? " open" : "")} aria-label=${t("Main navigation")}><a class="brand" href="/"><img src="/static/icon.svg" alt=""/>Aerie</a><div class="nav stack-s" style="gap:.1rem">${NAV().map(x => x === null ? html`<hr/>` : x && html`<a href=${"/" + x[0]} class=${(p[0] || "") === x[0] ? "on" : ""} aria-current=${(p[0] || "") === x[0] ? "page" : undefined}><${Ico} n=${x[1]}/>${x[2]}${x[0] === "zones" ? html`<span class="count">${S.zones.filter(z => !z.builtin).length || ""}</span>` : x[0] === "settings" && S.me.update ? html`<span class="dotnew" title=${t("Version {v} is available", { v: S.me.update })}>${S.me.update}</span>` : x[0] === "backups" && S.me.backup ? html`<span class="dotnew bad" title=${t("The last backup or its test failed")}>!</span>` : null}</a>`)}</div>
      <footer class="small"><span class="dim">${S.me.name}</span><button type="button" class="btn quiet s" style="justify-content:start;padding-left:0" onClick=${() => api("/logout", {}).finally(() => set({ me: null }))}><${Ico} n="log-out"/>${t("Sign out")}</button><span class="faint">Aerie ${S.me.version}</span></footer></nav>
    <main class="main" onClick=${() => S.menu && set({ menu: false })}><header class="bar"><${Btn} kind="quiet" cls="sq burger" icon="menu" label=${t("Menu")} onClick=${e => { e.stopPropagation(); set({ menu: !S.menu }); }}/><button type="button" class="find" onClick=${() => set({ palette: true })}><${Ico} n="search"/><span class="cut">${t("Find a record, address, zone or page")}</span><kbd>Ctrl K</kbd></button><span class="grow"></span><${LangSwitch}/><${Btn} kind="quiet" cls="sq" icon=${theme() === "dark" ? "sun" : "moon"} label=${theme() === "dark" ? t("Light theme") : t("Dark theme")} onClick=${() => setTheme(theme() === "dark" ? "light" : "dark")}/></header>
      <div class="page">${S.drift.length ? html`<${Note} icon="git-compare"><p><b>${tn(S.drift.length, "file")} ${t("changed on the server.")}</b> ${t("BIND would refuse them, so they are not loaded yet.")}</p>${S.refused.length ? html`<pre class="small preline">${S.refused.slice(0, 8).join("\n")}</pre>` : null}${can("editor") && html`<div><${Btn} cls="s" onClick=${() => sdr(true)}>${t("Show the changes")}</${Btn}></div>`}</${Note}>` : null}
        ${(S.raise.length || S.confNewer) && !S.drift.length ? html`<${Note} icon="refresh-cw"><p><b>${t("Edited on the server, loaded here, but BIND may still use the old data.")}</b> ${S.raise.length ? t("The serial was not raised in: {l}.", { l: S.raise.slice(0, 6).map(z => z.name).join(", ") + (S.raise.length > 6 ? " …" : "") }) : ""} ${S.confNewer ? t("The configuration was changed after BIND had read it.") : ""}</p>${can("editor") && html`<div><${Btn} cls="s" kind="primary" onClick=${() => api("/drift", { keep: "raise" }).then(r => { r.reload?.ok === false ? fail(r.reload.output) : toast(t("BIND is using the new data.")); refresh(); }, fail)}>${t("Raise serials and load into BIND")}</${Btn}></div>`}</${Note}>` : null}
        ${S.problems.map(x => html`<${Note} kind="bad" key=${x.path}><p><b class="mono">${x.path}</b>: ${x.error}</p></${Note}>`)}${page}</div></main></div>
    ${n && !S.review && !S.undo && !S.push && !S.editor && !S.host ? html`<div class="tray" role="region" aria-label=${t("Unpublished changes")}><${Drafted} ids=${draftZones()}/><${Drafted} pub ids=${draftZones(true)}/></div>` : null}
    ${S.host && html`<${HostSheet} key=${S.host.k} ip=${S.host.ip} name=${S.host.name} close=${() => set({ host: null })}/>`}${S.editor && html`<${Editor} key=${S.editor.k} e=${S.editor} close=${() => set({ editor: null })}/>`}${S.del && html`<${DeleteRecords} key=${S.del.k} o=${S.del} close=${() => set({ del: null })}/>`}${S.undo && html`<${Undo} key=${S.undo.k} o=${S.undo} close=${() => set({ undo: null })}/>`}${S.push && html`<${Push} key=${S.push.k} o=${S.push} close=${() => set({ push: null })}/>`}${S.review && html`<${Review} key=${S.review.k} o=${S.review} close=${() => set({ review: null })}/>`}${S.palette && html`<${Palette} close=${() => set({ palette: false })}/>`}${dr && html`<${Drift} close=${() => sdr(false)}/>`}<${Confirm}/><${Toasts}/>`;
}
function start(m) {
  if (m.prefs?.lang) { setLang(m.prefs.lang); store("lang", m.prefs.lang); } else if (lang() !== "en") api("/me", { prefs: { lang: lang(), theme: theme() } }).catch(() => { });
  if (m.prefs?.theme) { document.documentElement.dataset.theme = m.prefs.theme; store("theme", m.prefs.theme); }
  set({ me: m }); refresh().catch(fail);
}
S.me = false; render(html`<${App}/>`, document.getElementById("app"));
api("/me").then(start, () => set({ me: null }));
