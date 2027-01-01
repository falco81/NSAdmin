// One address: all its names, the reverse record and the device behind it, edited together.
import { PlanBox } from "./ipam.js";
import { html, useState, useEffect, useRef, Ico, Btn, Type, In, Sel, Layer, Note, Load, confirm, toast, fail } from "./ui.js";
import { t, ago, nf } from "./i18n.js";
import { withTtl, prefill, S, api, set, can, go, openHost, stage, unstage, zoneOf, relName, draftRequest, clearDraft, refresh, loadDhcp } from "./state.js";
import { reverseName, ip6 } from "./rr.js";
import { segText, utc, labelOf, big6, str6 } from "./network.js";
import { split6 } from "./map.js";
import { openReview } from "./review.js";
import { Wait, low, mapNow, waiting, wt } from "./pending.js";

const same = (a, b) => (a || "").replace(/\.$/, "").toLowerCase() === (b || "").replace(/\.$/, "").toLowerCase();
const canon = ip => { try { return ip6(ip) ? new URL(`http://[${ip}]/`).hostname.slice(1, -1) : ip.trim(); } catch { return ip; } };
export const full = (name, zone) => name === "@" || !name ? zone + "." : name.endsWith(".") ? name : `${name}.${zone}.`;
const bare = s => s.replace(/\.$/, "");

/** Puts unpublished changes over what the server knows about an address. */
export function withDraft(d) {
  const rn = reverseName(d.ip), rec = d.records.map(r => ({ ...r })), ptr = d.ptr.map(r => ({ ...r }));
  for (const [zid, l] of Object.entries(S.draft)) for (const o of l) {
    const z = S.zones.find(x => x.id === +zid); if (!z) continue; const list = o.rtype === "PTR" ? ptr : rec, old = o.id && [...rec, ...ptr].find(r => r.id === o.id);
    if (o.op === "delete") { if (old) old.gone = "del"; continue; }
    if (o.rtype !== "PTR" && o.rtype !== "A" && o.rtype !== "AAAA") continue;
    const here = o.rtype === "PTR" ? same(full(o.name, z.name), rn) : canon(o.rdata) === d.ip, row = { ...o, name: o.name, zone_id: z.id, zone: z.name, fqdn: full(o.name, z.name), draft: true };
    if (old) { if (here) Object.assign(old, row); else old.gone = "mod"; } else if (here) list.push(row);
  }
  return { ...d, records: rec.filter(r => !r.gone), ptr: ptr.filter(r => !r.gone), away: [...rec, ...ptr].filter(r => r.gone) };
}
export function useAddress(ip) {
  const [d, sd] = useState(null), now = useRef(ip); now.current = ip;
  useEffect(() => { sd(null); if (!ip) return; api("/address?ip=" + encodeURIComponent(ip)).then(x => now.current === ip && sd(x), e => now.current === ip && sd({ error: e.message })); }, [ip, S.rev]);
  return d;
}
/** A new PTR record that translates an address back to a name. */
export function ptrAdd(ip, target) { const rn = reverseName(ip), rz = zoneOf(rn); return rz ? [[rz.id, withTtl(rz.id, { op: "add", name: relName(rn, rz.name), rtype: "PTR", rdata: target, ttl: "", comment: "" })]] : []; }
export const ptrTo = (p, target) => [p.zone_id, { op: "update", id: p.id, key: p.key, name: p.name, ttl: p.ttl || "", rtype: "PTR", comment: p.comment || "", rdata: target }];
const put = l => l.forEach(([z, o]) => stage(z, o.key ? o : (({ key, ...x }) => x)(o)));
export const publishDraft = () => openReview({ request: draftRequest(), done: () => { clearDraft(); refresh(); } });

// ------------------------------------------------------------------ neighbours
/** Nearby addresses in the colours of the address map; a click moves there. */
function Strip({ ip, move }) {
  const [raw, sm] = useState(null), m = mapNow(raw); useEffect(() => { api("/ipmap").then(sm, () => { }); }, [S.rev]);
  let cells = [];
  if (m && !ip.includes(":")) {
    const p = ip.split("."), i = +p.pop(), net = p.join("."), n = m.nets.find(x => x.net === net) || { hosts: {} }, from = Math.max(1, Math.min(i - 7, 240));
    for (let k = from; k < from + 15; k++) { const h = n.hosts[k], x = n.dhcp?.leases[k] || n.dhcp?.arp[k]; cells.push({ ip: `${net}.${k}`, l: k, c: (h && h.wait !== "del" ? h.a.length && h.ptr.length ? "full" : "half" : x ? "lent" : "") + wt(h?.wait), n: h?.wait === "del" ? t("will be deleted") : h ? bare(h.a[0]?.name || h.ptr[0]?.name || "").split(".")[0] : n.dhcp?.leases[k]?.host || n.dhcp?.arp[k]?.name || t("free") }); }
  } else if (m) {
    const v = big6(ip), net = str6(v >> 64n << 64n), hosts = m.nets6.find(x => x.net === net)?.hosts || [], by = new Map(hosts.map(h => [h.ip, h])), sec = v >> 8n << 8n, last = Number(v & 255n), from = Math.max(0, Math.min(last - 5, 245));
    const near = split6({ hosts }).alone.some(h => h.ip === ip) ? hosts.slice(Math.max(0, Math.min(hosts.findIndex(h => h.ip === ip) - 5, hosts.length - 11))).slice(0, 11).map(h => h.ip) : [...Array(11).keys()].map(k => str6(sec + BigInt(from + k)));
    cells = near.map(x => { const h = by.get(x); return { ip: x, l: ":" + (x.split(":").pop() || "0"), c: (!h ? "" : h.a.length && h.ptr.length ? "full" : h.a.length || h.ptr.length ? "half" : h.dev ? "lent" : "") + wt(h?.wait), n: bare(h?.a[0]?.name || h?.ptr[0]?.name || h?.dev?.name || "").split(".")[0] || t("free") }; });
  }
  return html`<nav class="strip" aria-label=${t("Nearby addresses")}>${cells.map(c => html`<button type="button" key=${c.ip} class=${"addr " + c.c + (c.ip === ip ? " here" : "")} aria-current=${c.ip === ip ? "true" : undefined} title=${`${c.ip}\n${c.n}`} onClick=${() => c.ip !== ip && move(c.ip)}>${c.l}</button>`)}</nav>`;
}

// ----------------------------------------------------------------------- sheet
let uid = 0;
export function HostSheet({ ip, name, close }) {
  const d = useAddress(ip), dirty = useRef(false);
  const guard = async f => { if (dirty.current && !await confirm({ title: t("Leave without saving?"), text: t("The changes you made here are not in the draft yet."), yes: t("Leave"), danger: true })) return; dirty.current = false; f(); };
  const move = x => guard(() => set({ host: { ...S.host, ip: x, name: "" } })), shut = then => guard(() => { close(); if (typeof then === "function") then(); });
  if (!d || d.error) return html`<${Layer} kind="drawer" cls="host" title=${ip} close=${close}>${d?.error ? html`<${Note} kind="bad"><p>${d.error}</p></${Note}>` : html`<${Load}/>`}</${Layer}>`;
  return html`<${Sheet} key=${ip + S.rev + (S.host?.k || "")} undo=${x => guard(() => { unstage(x.zone_id, x); openHost(ip); })} d=${withDraft(d)} preset=${name} close=${close} shut=${shut} move=${move} dirty=${dirty}/>`;
}
/** Marks something the draft deletes or changes. */
const leaving = f => waiting().some(p => p.gone && f(p)) ? "wt-del" : "";
const badTtl = x => x && !/^(\d+[smhdw]?)+$/i.test(x), badName = x => /[\s;()"]/.test(x);
const Name = ({ fq, zone }) => { const f = bare(fq), z = "." + zone; return html`<span class="mono fq">${zone && f.toLowerCase().endsWith(z.toLowerCase()) ? html`<b>${f.slice(0, -z.length)}</b><span class="faint">${f.slice(-z.length)}</span>` : html`<b>${f}</b>`}</span>`; };

function Sheet({ d, preset, close, shut, move, dirty, undo }) {
  const Away = ({ x }) => html`<div class="nr wt-del"><${Type} v=${x.rtype}/><div class="nv nmx"><${Name} fq=${x.rtype === "PTR" ? x.rdata : full(x.name, x.zone)} zone=${x.zone}/></div><span class="nt small"><${Wait} w=${x.gone}/></span>${can("editor") && html`<span class="na"><${Btn} kind="quiet" cls="s sq" icon="undo-2" label=${t("Undo")} onClick=${() => undo(x)}/></span>`}</div>`, awayA = d.away.filter(x => x.rtype !== "PTR"), awayP = d.away.filter(x => x.rtype === "PTR");
  const toMap = () => shut(() => go(`/addresses/${d.ip.includes(":") ? str6(big6(d.ip) >> 64n << 64n) : d.ip.replace(/\.\d+$/, "")}?at=${d.ip}`));
  const forget = async () => await confirm({ title: t("Forget {x}?", { x: dv.title_text === d.ip ? d.ip : `${dv.title_text} (${d.ip})` }), text: t("The address will be shown as free. DNS, MikroTik and the IP plan stay as they are. The device comes back when a scan finds it again."), yes: t("Forget this device"), danger: true }) && shut(async () => { try { await api("/scan/forget", { ip: d.ip }); toast(t("{ip} was forgotten", { ip: d.ip })); set({ rev: S.rev + 1 }); loadDhcp(); } catch (e) { fail(e); } });
  const ed = can("editor"), six = d.ip.includes(":"), A = six ? "AAAA" : "A", dv = d.device, ls = d.lease, rz = d.reverse, zones = S.zones.filter(z => z.type === "master" && !z.builtin && z.file_id && !z.name.endsWith(".arpa"));
  const sug = preset || (dv && !dv.own ? labelOf(dv) : ""), used = d.records.length || d.ptr.length;
  // rows: existing A records. ptrs: PTR records, `link` ties one to the name it translates to, so both change together. news: forms for new records.
  const [rows, sr] = useState(() => d.records.map(x => ({ k: ++uid, ...x, ttl: x.ttl || "", comment: x.comment || "", was: { name: x.name, ttl: x.ttl || "", comment: x.comment || "" } })));
  const [ptrs, sp] = useState(() => d.ptr.map(x => ({ k: ++uid, ...x, text: bare(x.rdata), link: rows.find(y => same(full(y.name, y.zone), x.rdata))?.k || 0, was: bare(x.rdata) })));
  const form = (name = "", a = true, ptr = !!rz && !d.ptr.length) => ({ k: ++uid, name, zid: zones[0]?.id || 0, a, ptr: ptr && !!rz, ttl: "", comment: "" });
  const [news, sn] = useState(() => ed && (!used || preset && !d.records.some(x => same(full(x.name, x.zone), full(preset, zones[0]?.name || "")))) ? [form(sug)] : []);
  const up = (f, k, o) => f(l => l.map(x => x.k === k ? { ...x, ...o } : x)), focus = () => requestAnimationFrame(() => setTimeout(() => { const i = [...document.querySelectorAll(".host .form .nz input")].pop(); i?.focus({ preventScroll: true }); i?.closest(".form").scrollIntoView({ block: "nearest" }); }));
  const add = (...a) => { sn(l => [...l, form(...a)]); focus(); };
  const fq = x => full(x.name.trim(), x.zone);
  const by = k => rows.find(x => x.k === k), gone = p => p.del ?? !!(p.link && by(p.link)?.del), goal = p => p.link && by(p.link) && !by(p.link).del ? bare(fq(by(p.link))) : p.text;
  // a new form: the typed name may already contain the zone
  const nf1 = f => { const z = zones.find(x => x.id === +f.zid), n = f.name.trim(); if (!n) return ""; if (!z) return bare(n) + "."; return n.toLowerCase().endsWith("." + z.name.toLowerCase()) ? n + "." : full(n, z.name); };
  const live = rows.filter(x => !x.del), plive = ptrs.filter(p => !gone(p));
  const isA = n => live.some(x => same(fq(x), n)) || news.some(f => f.a && same(nf1(f), n)), isP = n => plive.some(p => same(goal(p), n)) || news.some(f => f.ptr && same(nf1(f), n));
  const errA = x => !x.name.trim() ? t("Enter a name") : badName(x.name.trim()) ? t("A name cannot contain spaces or quotes") : badTtl(x.ttl) ? t("Use a time such as 3600, 1h or 1w") : live.some(y => y !== x && same(fq(y), fq(x))) ? t("This name is here twice") : "";
  const errP = p => !goal(p) ? t("Enter a name") : badName(goal(p)) ? t("A name cannot contain spaces or quotes") : plive.some(y => y !== p && same(goal(y), goal(p))) ? t("This name is here twice") : "";
  const errN = f => { const n = nf1(f); return !n ? "" : badName(f.name.trim()) ? t("A name cannot contain spaces or quotes") : badTtl(f.ttl) ? t("Use a time such as 3600, 1h or 1w") : !f.a && !f.ptr ? t("Choose at least one record") : f.a && !zoneOf(n) ? t("This server does not manage the zone of this name, only a PTR record is possible.") : f.a && (live.some(x => same(fq(x), n)) || news.some(g => g !== f && g.a && same(nf1(g), n))) ? t("This {x} record already exists", { x: A }) : f.ptr && (plive.some(p => same(goal(p), n)) || news.some(g => g !== f && g.ptr && same(nf1(g), n))) ? t("This {x} record already exists", { x: "PTR" }) : ""; };
  const chA = x => x.was.name !== x.name.trim() || x.was.ttl !== x.ttl.trim() || x.was.comment !== x.comment.trim(), chP = p => !same(goal(p), p.was);
  const ops = [];
  if (ed) {
    for (const x of rows) x.del ? ops.push([x.zone_id, { op: "delete", id: x.id, key: x.key }]) : chA(x) && ops.push([x.zone_id, { op: "update", id: x.id, key: x.key, name: x.name.trim(), ttl: x.ttl.trim(), rtype: A, rdata: x.rdata, comment: x.comment.trim() }]);
    for (const p of ptrs) gone(p) ? ops.push([p.zone_id, { op: "delete", id: p.id, key: p.key }]) : chP(p) && ops.push(ptrTo(p, goal(p) + "."));
    for (const f of news) { const n = nf1(f), z = n && zoneOf(n); if (!n) continue; if (f.a && z) ops.push([z.id, withTtl(z.id, { op: "add", name: relName(n, z.name), rtype: A, rdata: d.ip, ttl: f.ttl.trim(), comment: f.comment.trim() })]); if (f.ptr) ops.push(...ptrAdd(d.ip, n)); }
  }
  const offered = !used && news.length === 1 && news[0].name === sug, bad = live.some(errA) || plive.some(errP) || news.some(errN), n = ops.length; dirty.current = n > 0 && !offered;
  const save = pub => { if (bad || !n) return; put(ops); dirty.current = false; close(); pub ? publishDraft() : toast(t("Saved to the draft")); };
  const kv = [dv && dv.title_text !== dv.mac && [t("Device"), html`<b>${dv.own ? t("router") : dv.title_text}</b>${dv.random_mac && html` <span class="faint small">${t("(random MAC)")}</span>`}`], dv?.comment && dv.comment !== dv.title_text && [t("Comment"), dv.comment], (dv?.vendor || dv?.model) && [t("Made by"), dv.model || dv.vendor], (dv?.mac || ls?.mac) && ["MAC", html`<span class="mono">${dv?.mac || ls.mac}</span>${dv?.random_mac && dv.title_text === dv.mac && html` <span class="faint small">${t("(random MAC)")}</span>`}`],
    ls ? ["DHCP", html`<${Ico} n=${ls.static ? "lock" : "refresh-cw"} cls="lk"/>${ls.static ? t("reservation") : t("dynamic address")}${!ls.static && ls.expires ? `, ${t("{d} left", { d: ls.expires })}` : ""}`] : d.pool && dv && ["DHCP", t("In a DHCP range")], dv?.services?.length && [t("Services"), dv.services.join(", ")], dv?.title && dv.title !== dv.title_text && [t("Web page"), dv.title], dv?.port && [t("Port"), dv.port], d.asked ? [t("Queries in 24 hours"), html`<a href=${"/statistics?tab=log&client=" + encodeURIComponent(d.ip)} onClick=${() => close()}>${nf(d.asked)}</a>`] : null].filter(Boolean);
  const Acts = ({ x, set: f, name, dead, kill, back }) => ed && html`<span class="na">${dead ? html`<${Btn} kind="quiet" cls="s sq" icon="undo-2" label=${t("Undo")} onClick=${back}/>` : html`<${Btn} kind="quiet" cls="s sq" icon=${x.open ? "check" : "pencil"} label=${x.open ? t("Done") : t("Edit {x}", { x: name })} onClick=${() => up(f, x.k, { open: !x.open })}/><${Btn} kind="quiet" cls="s sq" icon="trash-2" label=${t("Delete {x}", { x: name })} onClick=${kill}/>`}</span>`;
  const Err = ({ e }) => e ? html`<p class="bad small" role="alert">${e}</p>` : null;
  return html`<${Layer} kind="drawer" cls="host" close=${shut}>
    <div class="hh"><div class="row between"><div class="hip"><h2>${d.ip}</h2><p class="small dim">${segText(d.segments) && html`<b>${segText(d.segments)}</b>`}${dv ? html`<span class="st"><i class=${"dot" + (dv.online ? " on" : "")}></i>${dv.online ? t("online") : dv.last ? t("Last seen {d}", { d: ago(utc(dv.last)) }) : t("not seen yet")}</span>` : null}</p></div><span class="row"><${Btn} kind="quiet" cls="sq" icon="grid-3x3" label=${t("Show in the address map")} onClick=${toMap}/><${Btn} kind="quiet" cls="sq" icon="x" label=${t("Close")} onClick=${shut}/></span></div><${Strip} ip=${d.ip} move=${move}/></div>
    <div class="ob">
      ${!used ? html`<p class="hs"><${Ico} n="info"/>${dv && !dv.online && !ls ? dv.last ? t("Nothing answers here now, last seen {d}. DNS does not know the address.", { d: ago(utc(dv.last)) }) : t("Nothing answers here now and DNS does not know the address.") : dv || ls ? t("The address is in use, but DNS does not know it.") : d.pool ? t("Free, but in a DHCP range, so the router may give it to another device.") : d.away.length ? t("The address will be free after you publish.") : t("This address is free.")}</p>` : null}
      ${rows.length || ptrs.length || d.away.length ? html`<section class="rs a"><div class="rh"><div><h3>${t("Names that lead to this address")}</h3><p class="small dim">${t("Who asks for the name gets {ip}.", { ip: d.ip })}</p></div>${ed && html`<${Btn} cls="s" icon="plus" onClick=${() => add("", true)}>${t("Add a name")}</${Btn}>`}</div>
        <div class="names">${rows.map(x => { const e = !x.del && errA(x), back = isP(fq(x)), nm = bare(fq(x)); return html`<div key=${x.k} class=${"nr" + (x.del ? " gone" : "") + (x.draft && !x.del ? wt(x.key ? "new" : "mod") : "") + (x.open && !x.del ? " open" : "")}><${Type} v=${A}/>
          ${x.open && !x.del ? html`<div class="ne"><div class="nz"><${In} mono v=${x.name} set=${v => up(sr, x.k, { name: v })} aria-label=${t("Name")} aria-invalid=${e ? "true" : undefined}/><span class="sfx mono">.${x.zone}</span></div><div class="nx"><label><span>TTL</span><${In} v=${x.ttl} set=${v => up(sr, x.k, { ttl: v })} placeholder=${t("zone default")}/></label><label class="grow"><span>${t("Comment")}</span><${In} v=${x.comment} set=${v => up(sr, x.k, { comment: v })}/></label></div><${Err} e=${e}/></div>`
            : html`<div class="nv"><${Name} fq=${nm} zone=${x.zone}/>${x.comment && html`<span class="small dim cut">${x.comment}</span>`}</div>`}
          <span class="nt small faint">${x.del ? t("will be deleted") : chA(x) ? t("changed") : x.draft ? html`<${Wait} w=${x.key ? "new" : "mod"}/>` : x.ttl && !x.open ? `TTL ${x.ttl}` : ""}${!x.del && !x.open && ed && rz && !back && html`<${Btn} kind="quiet" cls="s" icon="plus" label=${t("Add a PTR record to {x}", { x: nm })} onClick=${() => sn(l => [...l, { ...form(nm + ".", false, true), zid: 0, quick: true }])}>PTR</${Btn}>`}</span>
          <${Acts} x=${x} set=${sr} name=${nm} dead=${x.del} kill=${() => up(sr, x.k, { del: true, open: false })} back=${() => up(sr, x.k, { del: false })}/></div>`; })}
          ${awayA.map(x => html`<${Away} key=${"a" + x.id} x=${x}/>`)}${!rows.length && !awayA.length && html`<p class="nr0 dim">${t("No name leads here.")}</p>`}</div></section>
      <section class="rs p"><div class="rh"><div><h3>${t("What the address translates back to")}</h3><p class="small dim">${t("Who asks about {ip} gets this name. There can be more of them.", { ip: d.ip })}</p></div>${ed && rz && html`<${Btn} cls="s" icon="plus" onClick=${() => add("", false, true)}>${t("Add a PTR record")}</${Btn}>`}</div>
        <div class="names">${ptrs.map(p => { const g = gone(p), e = !g && errP(p), to = goal(p), lost = !g && to && !isA(to); return html`<div key=${p.k} class=${"nr" + (g ? " gone" : "") + (p.draft && !g ? wt(p.key ? "new" : "mod") : "") + (p.open && !g ? " open" : "")}><${Type} v="PTR"/>
          ${p.open && !g ? html`<div class="ne"><div class="nz"><${In} mono v=${to} set=${v => up(sp, p.k, { text: bare(v.trim()), link: 0 })} aria-label=${t("Full name")} aria-invalid=${e ? "true" : undefined}/></div>${live.filter(x => !isP(fq(x))).length ? html`<div class="row wrap">${live.filter(x => !isP(fq(x))).map(x => html`<button type="button" class="btn s mono" key=${x.k} onClick=${() => up(sp, p.k, { text: bare(fq(x)), link: x.k })}>${bare(fq(x))}</button>`)}</div>` : null}<${Err} e=${e}/></div>`
            : html`<div class="nv"><${Name} fq=${to || "?"} zone=${zoneOf(to)?.name}/>${lost && html`<span class="small warn">${t("This name does not lead to {ip}.", { ip: d.ip })}</span>`}</div>`}
          <span class="nt small faint">${g ? p.del ? t("will be deleted") : t("deleted with the name") : chP(p) ? p.link ? t("changes with the name") : t("changed") : p.draft ? html`<${Wait} w=${p.key ? "new" : "mod"}/>` : ""}${lost && !p.open && ed && zoneOf(to) && !zoneOf(to).name.endsWith(".arpa") && html`<${Btn} kind="quiet" cls="s" icon="plus" label=${t("Add a record {x} to {y}", { x: A, y: to })} onClick=${() => sn(l => [...l, { ...form(to + ".", true, false), zid: 0, quick: true, ptr: false }])}>${A}</${Btn}>`}</span>
          <${Acts} x=${p} set=${sp} name=${"PTR " + to} dead=${g} kill=${() => up(sp, p.k, { del: true, open: false })} back=${() => up(sp, p.k, { del: false })}/></div>`; })}
          ${awayP.map(x => html`<${Away} key=${"a" + x.id} x=${x}/>`)}${!ptrs.length && !awayP.length && html`<p class="nr0 dim">${rz ? t("There is no PTR record.") : t("There is no reverse zone for this network, so no reverse record is possible.")}</p>`}</div></section>` : null}
      ${news.map(f => { const n = nf1(f), e = errN(f), nm = n ? bare(n) : ""; if (f.quick) return html`<div class="form quick" key=${f.k}><span class="tag good">${t("new")}</span><${Type} v=${f.a ? A : "PTR"}/><span class="mono small grow">${f.a ? `${nm} → ${d.ip}` : `${d.ip} → ${nm}`}</span><${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Remove")} onClick=${() => sn(l => l.filter(x => x.k !== f.k))}/>${e && html`<${Err} e=${e}/>`}</div>`;
        return html`<section class="form" key=${f.k}><div class="row between"><h3>${!f.a && f.ptr ? t("New PTR record") : used || news.length > 1 ? t("New name") : t("Use this address")}</h3>${(used || news.length > 1) && html`<${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Remove")} onClick=${() => sn(l => l.filter(x => x.k !== f.k))}/>`}</div>
          <div class="nz"><${In} mono v=${f.name} set=${v => up(sn, f.k, { name: v })} aria-label=${t("Name")} placeholder=${t("name, for example printer")} data-focus="1" aria-invalid=${e ? "true" : undefined}/><${Sel} aria-label=${t("Zone")} v=${f.zid} set=${v => up(sn, f.k, { zid: +v })} opts=${[...zones.map(z => [z.id, "." + z.name]), [0, t("full name")]]}/></div>
          <div class="mk"><span class="small dim">${t("This will be created:")}</span>
            <label class=${f.a ? "on" : ""}><input type="checkbox" checked=${f.a} onChange=${() => up(sn, f.k, { a: !f.a })}/><${Type} v=${A}/><span class="mono small">${nm || html`<i>${t("name")}</i>`}<span class="ar">→</span><wbr/>${d.ip}</span><span class="small faint">${t("name to address")}</span></label>
            ${rz ? html`<label class=${f.ptr ? "on" : ""}><input type="checkbox" checked=${f.ptr} onChange=${() => up(sn, f.k, { ptr: !f.ptr })}/><${Type} v="PTR"/><span class="mono small">${d.ip}<span class="ar">→</span><wbr/>${nm || html`<i>${t("name")}</i>`}</span><span class="small faint">${t("address to name")}</span></label>` : html`<p class="small faint">${t("There is no reverse zone for this network, so no reverse record is possible.")}</p>`}</div>
          ${f.more ? html`<div class="nx"><label><span>TTL</span><${In} v=${f.ttl} set=${v => up(sn, f.k, { ttl: v })} placeholder=${t("zone default")}/></label><label class="grow"><span>${t("Comment")}</span><${In} v=${f.comment} set=${v => up(sn, f.k, { comment: v })}/></label></div>` : html`<div><${Btn} kind="quiet" cls="s" onClick=${() => up(sn, f.k, { more: true })}>${t("TTL and comment")}</${Btn}></div>`}<${Err} e=${e}/></section>`; })}
      ${ed && !used && news.some(f => f.name.trim()) ? html`<div><${Btn} icon="plus" onClick=${() => add("", true)}>${t("Add another name")}</${Btn}></div>` : null}
      <${PlanBox} d=${d} move=${x => shut(() => go(x))}/>
      ${kv.length ? html`<section><h3>${t("On the network")}</h3><dl class="kv hk">${kv.map(([a, b]) => html`<dt>${a}</dt><dd>${b}</dd>`)}</dl>${ed && dv && !dv.online && !ls && dv.via.join() === "scan" ? html`<div class="row wrap"><${Btn} cls="s" icon="trash-2" onClick=${forget}>${t("Forget this device")}</${Btn}><span class="small dim grow">${t("Only an earlier scan knows it. It comes back when it answers again.")}</span></div>` : null}</section>` : null}
      ${d.others.length ? html`<section><h3>${t("Other addresses of the same names and device")}</h3><div class="hc">${d.others.map(o => html`<button type="button" key=${o.ip + o.name} class=${leaving(p => !p.ptr && p.ip === o.ip && low(p.name) === low(o.name))} onClick=${() => move(o.ip)}><${Type} v=${o.ip.includes(":") ? "AAAA" : "A"}/><span class="mono nmx">${o.ip}</span><span class="small dim cut">${o.name}</span><${Ico} n="chevron-right" cls="faint"/></button>`)}</div></section>` : null}
      ${d.refs.length ? html`<section><h3>${t("Records that depend on these names")}</h3><div class="hc">${d.refs.map(x => html`<a href=${"/zones/" + x.zone_id} key=${x.rtype + x.name + x.target} class=${leaving(p => p.rtype === x.rtype && low(p.fqdn) === low(x.name))} onClick=${() => close()}><${Type} v=${x.rtype}/><span class="mono">${x.name}</span><span class="small dim cut">${x.target.split(".")[0]}</span><${Ico} n="chevron-right" cls="faint"/></a>`)}</div>${rows.some(x => (x.del || x.name.trim() !== x.was.name) && d.refs.some(y => same(y.target, full(x.was.name, x.zone)))) && html`<${Note} icon="triangle-alert"><p>${t("You are removing or renaming a name that these records use. Change them too.")}</p></${Note}>`}</section>` : null}
    </div>
    ${ed && html`<div class="of"><span class="grow">${n && !offered ? t("Changes: {n}", { n }) : t("Nothing changes until you publish.")}</span><${Btn} disabled=${!n || bad} onClick=${() => save(false)}>${t("Save to draft")}</${Btn}><${Btn} kind="primary" disabled=${!n || bad} onClick=${() => save(true)}>${t("Review and publish")}</${Btn}></div>`}</${Layer}>`;
}

// ------------------------------------------------------------------ hover card
/** Replaces the plain tooltip of the address map. `body(i)` returns what to show for a cell. */
export function useHover(body) {
  const [h, sh] = useState(null), tm = useRef(), el = useRef();
  const off = () => { clearTimeout(tm.current); sh(null); };
  useEffect(() => { addEventListener("scroll", off, true); return () => { removeEventListener("scroll", off, true); clearTimeout(tm.current); }; }, []);
  const show = (c, wait) => { clearTimeout(tm.current); tm.current = setTimeout(() => { const r = c.getBoundingClientRect(); sh({ i: +c.dataset.i, r: { left: r.left, right: r.right, top: r.top, bottom: r.bottom } }); }, wait); };
  const on = { onPointerOver: e => { if (e.pointerType !== "mouse") return; const c = e.target.closest("[data-i]"); if (!c) return off(); if (h?.i !== +c.dataset.i) show(c, h ? 40 : 220); }, onPointerLeave: off, onClick: off, onFocusIn: e => { const c = e.target.closest("[data-i]"); if (c?.matches(":focus-visible")) show(c, 0); }, onFocusOut: off };
  const W = 300, x = h && Math.max(8, Math.min(h.r.left, innerWidth - W - 12)), below = h && h.r.bottom + 260 < innerHeight;
  return [on, h && html`<div class="hover" ref=${el} role="tooltip" style=${`width:${W}px;left:${x}px;${below ? `top:${h.r.bottom + 8}px` : `bottom:${innerHeight - h.r.top + 8}px`}`}>${body(h.i)}</div>`];
}
