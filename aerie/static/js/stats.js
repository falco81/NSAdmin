// Statistics and the log of single DNS queries.
import { html, useState, useEffect, useRef, Ico, Btn, Type, Field, In, Sel, Seg, Check, Tabs, Empty, Note, Load, State, useApi, toast, fail, confirm, download } from "./ui.js";
import { t, nf, lang, ago } from "./i18n.js";
import { S, api, can, go } from "./state.js";
import { openReview } from "./review.js";
import { QChart, Counters, Logs, mb } from "./views.js";

const pc = (a, b) => b && a && a / b < .001 ? "< 0,1 %".replace(",", lang() === "cs" ? "," : ".") : b ? nf(+(a / b * 100).toFixed(a / b < .1 ? 1 : 0)) + " %" : "0 %";
const sum = l => l.reduce((a, x) => a + x.n, 0);
const RESULT = () => ({ NOERROR: t("answered"), NXDOMAIN: t("name does not exist"), SERVFAIL: t("server failure"), REFUSED: t("refused"), FORMERR: t("malformed query"), NOTIMP: t("not supported"), NOTAUTH: t("not authorized") });
const ms = us => us === null ? "" : us < 1000 ? "< 1 ms" : nf(+(us / 1000).toFixed(us < 1e4 ? 1 : 0)) + " ms";
const when = s => new Date(s * 1000).toLocaleString(lang(), { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const logUrl = o => "/statistics?" + new URLSearchParams({ tab: "log", ...Object.fromEntries(Object.entries(o).filter(([, v]) => v !== "" && v !== undefined && v !== false)) });

export function Statistics({ q }) {
  const s = useApi(() => api("/collection"), [S.rev]), tab = q.tab || "traffic";
  return html`<div class="head"><div><h1>${t("Statistics")}</h1></div></div>
    <${Tabs} v=${tab} set=${k => go("/statistics?tab=" + k, true)} tabs=${[["traffic", t("Traffic")], ["log", t("Query log")], ["server", t("Server log")], ["counters", t("Counters")], ["collection", t("Collection")]]}/>
    ${tab === "server" ? html`<${Logs}/>` : tab === "counters" ? html`<${Counters}/>` : html`<${State} s=${s}>${() => { const c = s.data;
      if (tab === "collection") return html`<${Collection} c=${c} reload=${s.reload}/>`;
      return html`${c.on && c.error && html`<${Note} icon="triangle-alert"><p>${t("Reading the queries failed: {e}", { e: c.error })}</p></${Note}>`}${!c.on && html`<${TurnOn} c=${c}/>`}${c.on || c.first ? tab === "log" ? html`<${QueryLog} q=${q} c=${c} key=${JSON.stringify(q)}/>` : html`<${TrafficPage} c=${c}/>` : null}`; }}</${State}>`}`;
}
const review = c => openReview({ request: c.request });
function TurnOn({ c }) {
  return html`<div class="panel"><div class="pb stack-s" style="max-width:74ch"><h2>${t("Detailed collection is off")}</h2><p>${t("BIND can write down every answered query: who asked, for what, with which result and how fast. This page then shows the busiest devices, the most frequent names, names that do not exist and errors, with a searchable log.")}</p>
    <p class="dim small">${t("It adds two settings to named.conf. You see the change before you publish it. The log shows which device asks for which names, so think about who may see it.")}</p>
    ${!c.available ? html`<${Note} icon="triangle-alert"><p>${t("This build of BIND has no dnstap support, so the collection cannot be turned on.")}</p></${Note}>` : c.foreign ? html`<${Note} icon="triangle-alert"><p>${t("named.conf already has other dnstap settings. Remove them first in Server configuration.")}</p></${Note}>` : can("admin") ? html`<div><${Btn} kind="primary" disabled=${!c.request} onClick=${() => review(c)}>${t("Turn on the collection")}</${Btn}></div>` : html`<p>${t("An administrator can turn it on.")}</p>`}</div></div>`;
}

// -------------------------------------------------------------------- traffic
const Tile = ({ label, value, sub, onClick }) => html`<div class="tile"><span class="dim small">${label}</span><b class="num">${value}</b><span class="small faint">${sub || "\u00a0"}</span></div>`;
function Bars({ title, l, total, name, pick, empty, hue, top }) {
  const m = top || l[0]?.n || 1;
  return html`<section class="panel"><div class="ph"><h2>${title}</h2></div>${l.length ? html`<div class="bars">${l.map(x => { const [a, b] = name ? name(x.k) : [x.k]; const inner = html`<span class="cut">${a}</span><span class="cut faint small">${b}</span><span class="num small">${nf(x.n)}</span><span class="num small faint">${pc(x.n, total)}</span><i style=${`width:${Math.max(.5, x.n / m * 100)}%${hue ? `;background:${hue(x.k)}` : ""}`}></i>`;
    return pick ? html`<button type="button" key=${x.k} class="bl" title=${x.k} onClick=${() => go(pick(x.k))}>${inner}</button>` : html`<div key=${x.k} class="bl">${inner}</div>`; })}</div>` : html`<${Empty}>${empty || t("Nothing yet.")}</${Empty}>`}</section>`;
}
function TrafficPage({ c }) {
  const [r, sr] = useState("24"), s = useApi(() => api("/traffic?hours=" + r), [r]);
  useEffect(() => { const i = setInterval(() => !document.hidden && s.reload(), 30000); return () => clearInterval(i); }, [r]);
  return html`<div class="row between wrap"><p class="dim">${c.on ? c.last ? t("Last query {d}.", { d: ago(new Date(c.last * 1000).toISOString()) }) : t("Waiting for the first queries.") : t("Older data, nothing new is being collected.")}</p><${Seg} v=${r} set=${sr} label=${t("Period")} opts=${[["1", t("Hour")], ["24", t("Day")], ["168", t("Week")], ["720", t("Month")], ["8760", t("Year")]]}/></div>
    <${State} s=${s}>${() => { const d = s.data, T = d.top, all = d.total, nx = T.r.find(x => x.k === "NXDOMAIN")?.n || 0, bad = T.r.filter(x => !["NOERROR", "NXDOMAIN"].includes(x.k)).reduce((a, x) => a + x.n, 0);
      if (!all) return html`<div class="panel"><${Empty}><p>${c.on ? t("No queries in this period yet. BIND writes them in small batches, so the first ones appear within a minute.") : t("No queries in this period.")}</p></${Empty}></div>`;
      const lat = d.lat.map((x, i) => ({ k: t("under {n} ms", { n: nf(x) }), n: T.l.find(y => y.k === String(i))?.n || 0 })).concat([{ k: t("over 1 second"), n: T.l.find(y => y.k === String(d.lat.length))?.n || 0 }]), ln = sum(T.l), fast = lat.slice(0, 3).reduce((a, x) => a + x.n, 0);
      const ch = d.before && (all - d.before) / d.before, own = T.o.find(x => x.k === "1")?.n || 0, who = k => d.names[k] ? [d.names[k], k] : [k];
      return html`<div class="tiles"><${Tile} label=${t("Queries")} value=${nf(all)} sub=${ch !== null && isFinite(ch) && d.before > 50 ? t("{p} % against the previous period", { p: (ch > 0 ? "+" : "") + nf(Math.round(ch * 100)) }) : ""}/><${Tile} label=${t("Devices")} value=${nf(d.clients)} sub=${t("addresses that asked")}/><${Tile} label=${t("Name does not exist")} value=${pc(nx, all)} sub=${nf(nx)}/><${Tile} label=${t("Errors")} value=${pc(bad, all)} sub=${nf(bad)}/><${Tile} label=${t("Answered under 20 ms")} value=${pc(fast, ln)} sub=${t("from {n} measured", { n: nf(ln) })}/><${Tile} label=${t("From own zones")} value=${pc(own, all)} sub=${nf(own)}/></div>
        <section class="panel"><div class="ph"><h2>${t("Queries per minute")}</h2>${bad ? html`<div class="legend"><span><i class="key" style="background:var(--accent-ink)"></i>${t("all")}</span><span><i class="key" style="background:var(--bad)"></i>${t("errors")}</span></div>` : null}</div><div class="pb">${d.points.length > 1 ? html`<${QChart} data=${d.points.map(p => ({ t: p.t, v: +(p.n / d.step * 60).toFixed(1), f: bad ? +(p.f / d.step * 60).toFixed(1) : undefined }))}/>` : html`<${Empty}>${t("The chart appears after a few minutes.")}</${Empty}>`}</div></section>
        <div class="masonry"><${Bars} title=${t("Most active devices")} l=${T.c} total=${all} name=${who} pick=${k => logUrl({ client: k })}/><${Bars} title=${t("Most frequent domains")} l=${T.d} total=${all} pick=${k => logUrl({ name: k })}/>
          <${Bars} title=${t("Most frequent names")} l=${T.n} total=${all} pick=${k => logUrl({ name: k, exact: 1 })}/><${Bars} title=${t("Names that do not exist")} l=${T.x} total=${nx} pick=${k => logUrl({ name: k, exact: 1, rcode: 3 })} empty=${t("None.")}/>
          <${Bars} title=${t("Names that end with an error")} l=${T.e} total=${bad} pick=${k => logUrl({ name: k, exact: 1, rcode: "fail" })} empty=${t("None.")}/><${Bars} title=${t("Speed of answers")} l=${lat} total=${ln} top=${Math.max(...lat.map(x => x.n))}/>
          <${Bars} title=${t("Record types")} l=${T.t} total=${all} pick=${k => logUrl({ type: k })}/><${Bars} title=${t("Results")} l=${T.r} total=${all} name=${k => [RESULT()[k] || k, k]} hue=${k => k === "NOERROR" ? "var(--good)" : k === "NXDOMAIN" ? "var(--warn)" : "var(--bad)"}/></div>`; }}</${State}>`;
}

// ------------------------------------------------------------------ query log
const RC = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"];
function QueryLog({ q, c }) {
  const [f, sf] = useState({ name: q.name || "", client: q.client || "", type: q.type || "", rcode: q.rcode || "", slow: q.slow || "" }), [rows, sr] = useState(null), [names, sn] = useState({}), [live, sl] = useState(!!c.on), [more, sm] = useState(false), [err, se] = useState("");
  const ex = q.exact && f.name === q.name ? 1 : "", args = { ...f, exact: ex }, key = JSON.stringify(args), top = useRef(0), cur = useRef(key); cur.current = key;
  const get = o => api("/querylog?" + new URLSearchParams(Object.entries({ ...args, ...o }).filter(([, v]) => v !== "" && v !== undefined)));
  useEffect(() => { const h = setTimeout(async () => { try { const d = await get({ names: 1, limit: 100 }); if (cur.current !== key) return; se(""); sn(d.names); sr(d.rows); sm(d.rows.length === 100); top.current = d.rows[0]?.id || 0; } catch (e) { if (cur.current === key) { se(e.message); sr([]); } } }, 250); return () => clearTimeout(h); }, [key]);
  useEffect(() => { if (!live) return; let busy = false; const i = setInterval(async () => { if (busy || document.hidden) return; busy = true; try { const d = await get({ after: top.current, limit: 200 }); if (cur.current === key && d.rows.length) { top.current = d.rows[0].id; sr(o => [...d.rows, ...(o || [])].slice(0, 500)); } } catch { /* the next round tries again */ } busy = false; }, 3000); return () => clearInterval(i); }, [live, key]);
  const older = async () => { sl(false); try { const d = await get({ before: rows[rows.length - 1].id, limit: 100 }); sr(o => [...o, ...d.rows]); sm(d.rows.length === 100); } catch (e) { fail(e); } };
  const up = o => sf(x => ({ ...x, ...o })), one = f.client && !f.name || ex && !f.client;
  return html`${one ? html`<${Detail} key=${key} q=${{ client: f.client, name: f.name, exact: ex }} names=${names}/>` : null}
    <div class="panel"><div class="filters"><${In} v=${f.name} set=${v => up({ name: v })} placeholder=${t("Name, * for any text")} aria-label=${t("Name")}/><${In} v=${f.client} set=${v => up({ client: v })} placeholder=${t("Address of the device")} aria-label=${t("Address of the device")} style="max-width:220px"/>
      <${Sel} aria-label=${t("Type")} v=${f.type} set=${v => up({ type: v })} style="width:auto" opts=${[["", t("All types")], ...["A", "AAAA", "PTR", "HTTPS", "SVCB", "SOA", "NS", "MX", "TXT", "SRV", "CNAME", "DS", "DNSKEY", "NAPTR", "ANY", "AXFR", "IXFR"].concat(f.type).filter((x, i, a) => x && a.indexOf(x) === i).map(x => [x, x])]}/>
      <${Sel} aria-label=${t("Result")} v=${f.rcode} set=${v => up({ rcode: v })} style="width:auto" opts=${[["", t("All results")], ["0", RESULT().NOERROR], ["3", RESULT().NXDOMAIN], ["fail", t("all errors")], ["2", "SERVFAIL"], ["5", "REFUSED"]]}/>
      <${Sel} aria-label=${t("Speed")} v=${f.slow} set=${v => up({ slow: v })} style="width:auto" opts=${[["", t("Any speed")], ["50", t("over {n} ms", { n: 50 })], ["250", t("over {n} ms", { n: 250 })], ["1000", t("over 1 second")]]}/>
      <span class="grow"></span><span class="row" style="flex-wrap:nowrap">${c.on && html`<${Btn} icon=${live ? "pause" : "play"} onClick=${() => sl(!live)}>${live ? t("Pause") : t("Live")}</${Btn}>`}<${Btn} kind="quiet" cls="sq" icon="download" label=${t("Download as CSV")} onClick=${() => download("/api/querylog.csv?" + new URLSearchParams(Object.entries(args).filter(([, v]) => v !== "")))}/></span></div>
    ${err ? html`<div class="pb"><${Note} kind="bad"><p>${err}</p></${Note}></div>` : !rows ? html`<${Load}/>` : html`<div class="tw"><table class="rec qlog"><thead><tr><th>${t("Time")}</th><th>${t("Device")}</th><th>${t("Type")}</th><th>${t("Name")}</th><th>${t("Answer")}</th><th>${t("Source")}</th><th class="hide-m">${t("Protocol")}</th><th style="text-align:right">${t("Took")}</th></tr></thead><tbody>${rows.map(r => html`<tr key=${r.id}><td class="ui small dim num">${when(r.t)}</td><td class="ui"><button type="button" class="link" title=${r.client} onClick=${() => go(logUrl({ client: r.client }))}>${names[r.client] || html`<span class="mono small">${r.client}</span>`}</button></td><td class="ui"><${Type} v=${r.type}/></td><td class="nm"><button type="button" class="link" onClick=${() => go(logUrl({ name: r.name, exact: 1 }))}>${r.name}</button></td>
      <td class="val">${r.rcode === "NOERROR" ? r.answer || html`<span class="faint inui">${t("empty")}</span>` : html`<span class=${"tag " + (r.rcode === "NXDOMAIN" ? "warn" : "bad")} title=${r.rcode}>${RESULT()[r.rcode] || r.rcode}</span>`}</td><td class="ui">${r.own ? html`<span class="tag">${t("own zone")}</span>` : html`<span class="small faint">${t("elsewhere")}</span>`}</td><td class="ui small dim hide-m">${r.proto}</td><td class="ui small num" style="text-align:right;white-space:nowrap">${ms(r.us)}</td></tr>`)}</tbody></table></div>${!rows.length ? html`<${Empty}>${t("Nothing matches.")}</${Empty}>` : more && html`<div class="pb"><${Btn} onClick=${older}>${t("Show older")}</${Btn}></div>`}`}</div>`;
}
function Detail({ q, names }) {
  const s = useApi(() => api("/querylog/detail?" + new URLSearchParams(Object.entries(q).filter(([, v]) => v !== ""))));
  if (!s.data || !s.data.n) return null; const d = s.data, l = d.names || d.clients;
  return html`<div class="two"><section class="panel"><div class="ph"><h2 style="overflow-wrap:anywhere">${q.client ? names[q.client] || q.client : q.name}</h2></div><dl class="kv pb">${[names[q.client] && [t("Address"), html`<span class="mono">${q.client}</span>`], [t("Queries in 24 hours"), nf(d.n)], [t("Name does not exist"), `${nf(d.nx)} (${pc(d.nx, d.n)})`], [t("Errors"), `${nf(d.fail)} (${pc(d.fail, d.n)})`], [t("Average time"), ms(d.us)], [t("First and last"), `${when(d.first)}, ${when(d.last)}`]].filter(Boolean).map(([a, b]) => html`<dt>${a}</dt><dd class="num">${b}</dd>`)}<dt>${t("Record types")}</dt><dd class="pairs">${d.types.map(x => html`<span><${Type} v=${x.k}/><span class="small dim num">${nf(x.n)}</span></span>`)}</dd></dl></section>
    <${Bars} title=${q.client ? t("What it asks for most") : t("Who asks for it")} l=${l} total=${d.n} name=${k => d.clients && names[k] ? [names[k], k] : [k]} pick=${k => d.names ? logUrl({ client: q.client, name: k, exact: 1 }) : logUrl({ client: k, name: q.name, exact: 1 })}/></div>`;
}

// ----------------------------------------------------------------- collection
function Collection({ c, reload }) {
  const [f, sf] = useState(c.settings), up = o => sf(x => ({ ...x, ...o })), dirty = JSON.stringify(f) !== JSON.stringify(c.settings), ad = can("admin");
  const save = async () => { try { await api("/collection", f); toast(t("Saved")); reload(); } catch (e) { fail(e); } };
  const wipe = async () => { if (await confirm({ title: t("Delete all collected queries?"), text: t("The log and the statistics are deleted. This cannot be undone."), yes: t("Delete"), danger: true })) { try { await api("/collection/clear", {}); toast(t("Deleted")); reload(); } catch (e) { fail(e); } } };
  return html`${!c.on ? html`<${TurnOn} c=${c}/>` : html`<div class="panel"><div class="ph"><h2>${t("Detailed collection is on")}</h2>${ad && html`<${Btn} cls="s" onClick=${() => review(c)}>${t("Turn off the collection")}</${Btn}>`}</div><dl class="kv pb">${[[t("Queries in the log"), nf(c.rows)], c.since && [t("Oldest"), when(c.since)], [t("Size in the database"), mb(c.size)], c.lag > 5e6 && [t("Waiting to be read"), mb(c.lag)]].filter(Boolean).map(([a, b]) => html`<dt>${a}</dt><dd class="num">${b}</dd>`)}</dl>${c.error && html`<div class="pb"><${Note} icon="triangle-alert"><p>${t("Reading the queries failed: {e}", { e: c.error })}</p></${Note}></div>`}</div>`}
    ${ad && html`<div class="panel"><div class="ph"><h2>${t("What to keep")}</h2></div><div class="pb stack" style="max-width:640px"><${Check} v=${f.log} set=${v => up({ log: v })}>${t("Keep single queries, not only totals")}</${Check}><${Check} v=${f.shorten} set=${v => up({ shorten: v })}>${t("Shorten addresses of devices, so only the network is visible")}</${Check}>
      <div class="grid2"><${Field} label=${t("Days in the query log")} hint=${t("At most 90 days and six million queries.")}><${In} type="number" min="1" max="90" v=${f.days} set=${v => up({ days: v })}/></${Field}><${Field} label=${t("Days of hourly totals")}><${In} type="number" min="1" max="1100" v=${f.summary} set=${v => up({ summary: v })}/></${Field}></div>
      <div class="row wrap"><${Btn} kind="primary" disabled=${!dirty} onClick=${save}>${t("Save")}</${Btn}>${c.rows || c.first ? html`<${Btn} kind="danger" onClick=${wipe}>${t("Delete all collected queries")}</${Btn}>` : null}</div></div></div>`}`;
}
