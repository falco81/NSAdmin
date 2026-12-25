// The IP plan: networks, VLANs and addresses. Drawing one network is in looks.js.
import { html, useState, useEffect, useMemo, Ico, Btn, Field, In, Area, Sel, Seg, Check, Layer, Note, Tabs, State, Empty, Load, useApi, toast, fail, confirm, download } from "./ui.js";
import { t, ago } from "./i18n.js";
import { S, api, set, go, can, openHost } from "./state.js";
import { utc, norm6 } from "./network.js";
import { useHover } from "./host.js";
import { COLORS, Facts, Key, Look, LOOKS, Tiles, busy, hue, lookOf, maskOf, read, role, tail, titleOf, vlanOf } from "./looks.js";

const enc = encodeURIComponent, at = (net, ip) => `/ipam?net=${enc(net)}${ip ? "&at=" + enc(ip) : ""}`;
/** A section of a large network; unlike at() it does not mark any address. */
const part = (net, ip) => `/ipam?net=${enc(net)}&from=${enc(ip)}`;
const plan = () => set({ plan: (S.plan || 0) + 1 });
const send = async (act, d, text) => { const r = await api("/ipam/" + act, d); toast(text); plan(); return r; };
const COLOR = () => ({ blue: t("Blue"), gold: t("Gold"), green: t("Green"), violet: t("Violet"), coral: t("Coral"), pink: t("Pink"), teal: t("Teal") });

// ------------------------------------------------------------------------ forms
/** Fields a router fills in. A field follows the router until somebody writes into it, clearing included; the button gives it back to the router. */
const useOwn = (auto, was, f, sf) => {
  const [own, so] = useState(was || []);
  return { own, val: k => own.includes(k) ? f[k] ?? "" : auto[k] || "",
    put: k => v => { sf(o => ({ ...o, [k]: v })); so(l => v || auto[k] ? l.includes(k) ? l : [...l, k] : l.filter(x => x !== k)); },
    back: k => { sf(o => ({ ...o, [k]: "" })); so(l => l.filter(x => x !== k)); } };
};
const Synced = ({ k, label, auto, o, hint, ...p }) => { const a = auto[k], mine = o.own.includes(k);
  return html`<div class="synced"><${Field} label=${label} hint=${!a ? hint : !mine ? t("Follows the router. Your own text or an empty field stops that.") : o.val(k) ? t("Your own value, the router has: {x}", { x: a }) : t("Kept empty, the router has: {x}", { x: a })}><${In} v=${o.val(k)} set=${o.put(k)} ...${p}/></${Field}>${a && mine && !p.disabled && html`<${Btn} kind="quiet" cls="s" icon="undo-2" onClick=${() => o.back(k)}>${t("Reset to the router")}</${Btn}>`}</div>`; };
/** Creates or edits a network. A network known only from a router gets its own entry once it is saved. */
function NetForm({ n, close, done }) {
  const old = n.planned ? n.net : "", auto = n.auto || {}, has = k => n.own?.includes(k) && n[k] || "";
  const [f, sf] = useState(() => ({ net: n.net || "", name: has("name"), vlan: has("vlan"), gateway: has("gateway"), color: n.planned && n.color || "", customer: n.customer || "", contact: n.contact || "", address: n.address || "", acl: n.acl || "", speed: n.speed || "", note: n.note || "" })), [b, sb] = useState(false);
  const up = k => v => sf(o => ({ ...o, [k]: v })), p = +f.net.split("/")[1], v4 = !f.net.includes(":"), fixed = !!n.auto && !n.planned, o = useOwn(auto, n.own, f, sf);
  const save = async () => { sb(true); try { const r = await send("net", { ...f, own: o.own, old }, t("Saved to the plan")); close(); done?.(r.net, old); } catch (e) { fail(e); sb(false); } };
  const T = (k, l, h, o = {}) => html`<${Field} label=${l} hint=${h}><${In} v=${f[k]} set=${up(k)} ...${o}/></${Field}>`;
  return html`<${Layer} title=${n.net && (n.planned || n.auto) ? t("Edit the network") : t("New network")} width=${680} close=${close} foot=${html`<span class="grow">${t("Only the plan changes, not DNS or the router.")}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${b || !/\/\d+$/.test(f.net.trim())} onClick=${save}>${t("Save")}</${Btn}>`}><div class="stack">
    <div class="grid2">${T("net", t("Network"), v4 && p >= 0 && p <= 32 ? t("Mask {m}", { m: maskOf(p) }) : t("For example 192.0.2.0/24 or 2001:db8::/64"), { mono: true, disabled: fixed })}<${Synced} k="name" label=${t("Name")} auto=${auto} o=${o}/></div>
    <div class="grid2"><${Synced} k="vlan" label="VLAN" auto=${auto} o=${o} hint=${t("1 to 4094")} inputmode="numeric"/><${Synced} k="gateway" label=${t("Gateway")} auto=${auto} o=${o} mono/></div>
    <fieldset class="swatches"><legend class="lab">${t("Colour")}</legend>${["", ...COLORS].map(c => html`<label key=${c} style=${c ? hue(c) : ""} class=${c ? "" : "auto"} title=${c ? COLOR()[c] : t("Chosen automatically")}><input type="radio" name="color" checked=${f.color === c} onChange=${() => up("color")(c)} aria-label=${c ? COLOR()[c] : t("Chosen automatically")}/>${!c && t("Automatic")}</label>`)}</fieldset>
    <div class="grid2">${T("customer", t("Customer"))}${T("contact", t("Technical contact"))}</div><div class="grid2">${T("address", t("Contact address"))}${T("acl", t("ACL list"))}${T("speed", t("Speed"))}</div>
    <${Field} label=${t("Note")}><${Area} v=${f.note} set=${up("note")}/></${Field}></div></${Layer}>`;
}
function SplitForm({ net, close }) {
  const p = +net.split("/")[1], max = net.includes(":") ? 128 : 32, l = [...Array(Math.min(8, max - p)).keys()].map(i => p + i + 1), [q, sq] = useState(l[0]), [b, sb] = useState(false), n = 2 ** (q - p), size = max - q;
  const run = async () => { sb(true); try { await send("split", { net, prefix: q }, t("The network is divided")); close(); } catch (e) { fail(e); sb(false); } };
  return html`<${Layer} title=${t("Divide {x}", { x: net })} width=${480} close=${close} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${b} onClick=${run}>${t("Divide")}</${Btn}>`}><div class="stack"><${Field} label=${t("Size of the parts")}><${Sel} v=${q} set=${v => sq(+v)} opts=${l.map(x => [x, `/${x}, ${t("{n} parts", { n: 2 ** (x - p) })}`])}/></${Field}>
    <p class="dim">${t("{n} networks will be added to the plan, each with {m} addresses. Networks that are already there stay as they are.", { n, m: size > 32 ? "2^" + size : 2 ** size })}</p></div></${Layer}>`;
}
/** Free places of a chosen size inside a network. */
function FreeForm({ net, close, create }) {
  const p = +net.split("/")[1], v6 = net.includes(":"), max = v6 ? 128 : 32, l = [...Array(max - p).keys()].map(i => p + i + 1).filter(x => v6 ? x % 4 === 0 || x === 127 : x < 32), [q, sq] = useState(() => l.includes(v6 ? 64 : 28) ? (v6 ? 64 : 28) : l[l.length > 1 ? 1 : 0]);
  const s = useApi(() => api(`/ipam/free?net=${enc(net)}&prefix=${q}`), [q]);
  return html`<${Layer} title=${t("Find free space in {x}", { x: net })} width=${560} close=${close}><div class="stack"><${Field} label=${t("Size of the network")}><${Sel} v=${q} set=${v => sq(+v)} opts=${l.map(x => [x, `/${x}${v6 ? "" : `, ${maskOf(x)}, ${t("{n} addresses", { n: 2 ** (32 - x) })}`}`])}/></${Field}>
    <${State} s=${s}>${() => s.data.free.length ? html`<ul class="ffree">${s.data.free.map(x => html`<li key=${x.net}><button type="button" onClick=${() => create(x.net)}><b class="mono">${x.net}</b>${x.used ? html`<span class="tag warn">${t("In use: {n}", { n: x.used })}</span>` : html`<span class="tag good">${t("free")}</span>`}<${Ico} n="plus"/></button></li>`)}</ul>` : html`<${Empty}>${t("No free space of this size is left.")}</${Empty}>`}</${State}></div></${Layer}>`;
}
function VlanForm({ v, close }) {
  const [f, sf] = useState({ vid: v.vid || "", name: v.own?.includes("name") ? v.name : "", note: v.note || "" }), [b, sb] = useState(false), up = k => x => sf(o => ({ ...o, [k]: x })), auto = v.auto || {}, o = useOwn(auto, v.own, f, sf);
  const run = async d => { sb(true); try { await send("vlan", { ...f, own: o.own, old: v.planned ? v.vid : "", ...d }, d ? t("Removed from the plan") : t("Saved to the plan")); close(); } catch (e) { fail(e); sb(false); } };
  return html`<${Layer} title=${v.vid ? `VLAN ${v.vid}` : t("New VLAN")} width=${460} close=${close} foot=${html`${v.planned ? html`<${Btn} kind="danger" disabled=${b} onClick=${() => run({ vid: v.vid, delete: true })}>${t("Remove")}</${Btn}>` : null}<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${b || !f.vid} onClick=${() => run()}>${t("Save")}</${Btn}>`}><div class="stack"><${Field} label=${t("Number")} hint=${t("1 to 4094")}><${In} v=${f.vid} set=${up("vid")} inputmode="numeric" disabled=${!!v.vid && !v.planned}/></${Field}><${Synced} k="name" label=${t("Name")} auto=${auto} o=${o}/><${Field} label=${t("Note")}><${Area} v=${f.note} set=${up("note")}/></${Field}></div></${Layer}>`;
}
/** The part of the address panel that belongs to the plan. */
export function PlanBox({ d, move }) {
  const ed = can("editor"), p = d.plan || {}, blank = { state: "", name: "", customer: "", contact: "", address: "", acl: "", speed: "", note: "" }, was = Object.fromEntries(Object.keys(blank).map(k => [k, p[k] || ""]));
  const [f, sf] = useState(was), [b, sb] = useState(false), [kept, sk] = useState(was), [open, so] = useState(Object.values(was).some(Boolean)), n = d.net, up = k => v => sf(o => ({ ...o, [k]: v })), auto = { name: d.router_name || "" }, o = useOwn(auto, p.own, f, sf), [kown, sko] = useState(p.own || []), dirty = Object.keys(blank).some(k => f[k] !== kept[k]) || kown.length !== o.own.length;
  const save = async () => { sb(true); try { await send("ip", { ...f, own: o.own, ip: d.ip }, t("Saved to the plan")); sk(f); sko(o.own); } catch (e) { fail(e); } sb(false); };
  const L = [["name", t("Description")], ["customer", t("Customer")], ["contact", t("Technical contact")], ["address", t("Contact address")], ["acl", t("ACL list")], ["speed", t("Speed")]];
  return html`<section class="rs planbox"><div class="rh"><div><h3>${t("IP plan")}</h3><p class="small dim">${n ? html`<button type="button" class="link" style=${hue(n)} onClick=${() => move(at(n.net, d.ip))}><i class="sw"></i><b>${titleOf(n)}</b> <span class="mono">${n.net}</span> ${vlanOf(n)}</button>` : html`<button type="button" class="link" onClick=${() => move(at(d.ip.includes(":") ? d.ip + "/64" : d.ip + "/24", d.ip))}>${t("The address is in no planned network.")}</button>`}</p></div>${ed && !open && html`<${Btn} cls="s" icon="pencil" onClick=${() => so(true)}>${t("Add a note")}</${Btn}>`}</div>
    ${open && html`<div class="stack-s pform"><${Seg} v=${f.state} set=${x => ed && up("state")(x)} label=${t("State")} opts=${[["", t("not set")], ["used", t("in use")], ["reserved", t("reserved")]]}/><div class="grid2">${L.map(([k, l]) => k === "name" ? html`<${Synced} key=${k} k="name" label=${l} auto=${auto} o=${o} disabled=${!ed}/>` : html`<${Field} label=${l} key=${k}><${In} v=${f[k]} set=${up(k)} disabled=${!ed} placeholder=${n?.[k] || ""}/></${Field}>`)}</div><${Field} label=${t("Note")}><${Area} v=${f.note} set=${up("note")} disabled=${!ed}/></${Field}>${ed && html`<div class="row"><${Btn} disabled=${b || !dirty} onClick=${save}>${t("Save to the plan")}</${Btn}><span class="small dim">${t("Saved at once, without publishing.")}</span></div>`}</div>`}</section>`;
}

// --------------------------------------------------------------------- overview
const SRC = () => ({ plan: t("plan"), router: t("router"), dhcp: "DHCP", dns: "DNS" });
function Nets({ d, f, edit }) {
  const q = f.trim().toLowerCase(), hit = n => [n.net, n.name, n.customer, n.contact, n.address, n.note, n.iface, vlanOf(n), n.vlan_name].join(" ").toLowerCase().includes(q), keep = new Set();
  const by = new Map(d.nets.map(n => [n.net, n]));
  d.nets.filter(hit).forEach(n => { for (let x = n; x && !keep.has(x.net); x = by.get(x.parent)) keep.add(x.net); });
  const l = d.nets.filter(n => keep.has(n.net));
  return !l.length ? html`<div class="panel"><${Empty}>${q ? t("Nothing matches.") : t("There are no networks yet. Add the first one, or connect a MikroTik router in Settings.")}</${Empty}></div>` : [4, 6].map(v => { const m = l.filter(n => n.v === v); return m.length ? html`<section class="panel" key=${v}><div class="ph"><h2>IPv${v}</h2><span class="small dim">${t("Networks: {n}", { n: m.length })}</span></div><div class="tw"><table class="inets"><thead><tr><th>${t("Network")}</th><th>${t("Name")}</th><th>VLAN</th><th>${t("Customer")}</th><th>${t("In use")}</th><th>${t("Source")}</th><th></th></tr></thead><tbody>${m.map(n => html`<tr key=${n.net} class="link" style=${hue(n)} onClick=${() => go(at(n.net))}><td class="nw" style=${`padding-left:${.9 + n.depth * 1.4}rem`}><i class="sw"></i><a class="mono" href=${at(n.net)} onClick=${e => e.stopPropagation()}>${n.net}</a></td><td>${n.name || html`<span class="faint">${n.iface || "–"}</span>`}</td><td class="nw">${n.vlan ? html`<span class="vtag">${n.vlan}</span> <span class="small dim">${n.vlan_name}</span>` : ""}</td><td>${n.customer}</td><td class="nw">${n.v === 4 && n.size ? html`<span class="use"><i style=${`width:${Math.min(100, 100 * n.used / n.size)}%`}></i></span><span class="small num">${n.used} / ${n.size}</span>` : html`<span class="small num">${n.used}</span>`}</td><td class="small dim nw">${n.src.map(x => SRC()[x]).join(", ")}</td><td class="nw">${can("editor") && html`<${Btn} kind="quiet" cls="s sq" icon="pencil" label=${t("Edit {x}", { x: n.net })} onClick=${e => { e.stopPropagation(); edit(n); }}/>`}</td></tr>`)}</tbody></table></div></section>` : null; });
}
function Vlans({ d, f, edit }) {
  const q = f.trim().toLowerCase(), l = d.vlans.filter(v => [v.vid, v.name, v.note, ...v.routers, ...v.nets.map(n => n.net + " " + n.name + " " + n.customer)].join(" ").toLowerCase().includes(q));
  return !l.length ? html`<div class="panel"><${Empty}>${q ? t("Nothing matches.") : t("No VLAN is known yet.")}</${Empty}></div>` : html`<div class="vgrid">${l.map(v => html`<article class="panel vcard" key=${v.vid}><div class="row"><b class="vno">${v.vid}</b><div class="grow"><b class="cut">${v.name || t("Unnamed VLAN")}</b>${v.routers.length ? html`<p class="small dim cut">${v.routers.join(", ")}</p>` : null}</div>${can("editor") && html`<${Btn} kind="quiet" cls="s sq" icon="pencil" label=${t("Edit {x}", { x: "VLAN " + v.vid })} onClick=${() => edit(v)}/>`}</div>${v.note && html`<p class="small dim">${v.note}</p>`}${v.nets.length ? html`<ul>${v.nets.map(n => html`<li key=${n.net} style=${hue(n)}><a href=${at(n.net)}><i class="sw"></i><span class="mono">${n.net}</span><span class="cut dim">${n.name}</span></a></li>`)}</ul>` : html`<p class="small faint">${t("No network uses it.")}</p>`}</article>`)}</div>`;
}
const Find = ({ cur }) => { const [v, sv] = useState(""), ok = /^[\da-f.:]+(\/\d+)?$/i.test(v.trim()) && /[.:]/.test(v); const run = e => { e.preventDefault(); if (!ok) return; const x = v.trim(), ip = x.split("/")[0]; go(x.includes("/") ? at(x) : at(cur && !x.includes(":") === !cur.includes(":") && inside(x, cur) ? cur : x + (x.includes(":") ? "/64" : "/24"), x.includes(":") ? norm6(ip) : ip)); sv(""); };
  return html`<form class="row ifind" onSubmit=${run}><${In} mono v=${v} set=${sv} aria-label=${t("Open a network or address")} placeholder=${t("Open a network or address")}/><${Btn} type="submit" cls="sq" icon="chevron-right" label=${t("Open")} disabled=${!ok}/></form>`; };
function inside(ip, net) { if (ip.includes(":")) return false; const n = x => x.split(".").reduce((a, b) => a * 256 + +b, 0), [a, p] = net.split("/"), s = 2 ** (32 - p); return Math.floor(n(ip) / s) === Math.floor(n(a) / s); }

function Overview({ q, s }) {
  const [f, sf] = useState(""), [e, se] = useState(null), tab = q.tab === "vlans" ? "vlans" : "nets", ed = can("editor");
  return html`<div class="ipam stack"><div class="head"><div><h1>${t("IP plan")}</h1><p>${t("Networks, VLANs and addresses in one place. MikroTik, DHCP and DNS fill it in by themselves, you add the rest.")}</p></div><div class="row wrap"><${Find}/><${Btn} icon="download" onClick=${() => download("/api/ipam.csv")}>CSV</${Btn}>${ed && html`<${Btn} kind="primary" icon="plus" onClick=${() => se(tab === "vlans" ? { vlan: {} } : { net: {} })}>${tab === "vlans" ? t("New VLAN") : t("New network")}</${Btn}>`}</div></div>
    <${State} s=${s}>${() => html`<div class="stack"><div class="fbox"><${In} v=${f} set=${sf} aria-label=${t("Filter")} placeholder=${t("Filter by name, customer, VLAN or address")}/></div>${tab === "vlans" ? html`<${Vlans} d=${s.data} f=${f} edit=${v => se({ vlan: v })}/>` : html`<${Nets} d=${s.data} f=${f} edit=${n => se({ net: n })}/>`}</div>`}</${State}>
    ${e?.net && html`<${NetForm} n=${e.net} close=${() => se(null)} done=${(n, old) => !e.net.net && go(at(n))}/>`}${e?.vlan && html`<${VlanForm} v=${e.vlan} close=${() => se(null)}/>`}</div>`;
}

// ------------------------------------------------------------------ one network
function Windows({ d }) {
  return html`<section class="stack-s"><div class="row wrap between"><h2>${t("Sections with something in them")}</h2><span class="row"><${Btn} cls="s" disabled=${!d.before} onClick=${() => go(part(d.net, d.before), true)}>${t("Previous 256")}</${Btn}><${Btn} cls="s" disabled=${!d.after} onClick=${() => go(part(d.net, d.after), true)}>${t("Next 256")}</${Btn}></span></div>
    <div class="iwins">${d.windows.map(w => html`<button type="button" key=${w.net} aria-pressed=${String(w.net === d.window.net)} onClick=${() => go(part(d.net, w.first), true)}><b class="mono">${w.first}</b><span class="small dim">${t("In use: {n}", { n: w.used })}</span></button>`)}</div></section>`;
}
const Hover = ({ x, i }) => { const c = x.d.cells[i], n = x.d.blocks[c.b].net, r = role(c, x.d.v); return html`<div class="stack-s"><b class="mono">${c.ip}</b>${r && html`<span class="row" style=${hue(n)}><i class="sw"></i><b>${r}</b></span>`}<span>${c.names?.length ? c.names.slice(0, 4).join(", ") : c.name || (busy(c) ? t("without a name") : t("free"))}</span>${c.plan?.note && html`<i class="small">${c.plan.note}</i>`}${c.mac && html`<span class="small dim"><span class="mono">${c.mac}</span> ${c.vendor || ""}<br/>${c.online ? t("online") : c.last ? t("Last seen {d}", { d: ago(utc(c.last)) }) : t("offline")}${c.dhcp ? ", " + (c.dhcp === "static" ? t("reservation") : "DHCP") : ""}</span>`}${n && html`<span class="small" style=${hue(n)}><i class="sw"></i>${titleOf(n)} <span class="mono">${n.net}</span> ${vlanOf(n)}</span>`}${c.pool && html`<span class="small dim">${t("In a DHCP range")}</span>`}</div>`; };

function Net({ net, ip, from }) {
  const s = useApi(() => api(`/ipam/net?net=${enc(net)}${ip || from ? "&at=" + enc(ip || from) : ""}`), [net, ip, from, S.rev, S.plan, S.dhcp]), [f, sf] = useState(""), [only, so] = useState("all"), [sel, ss] = useState(-1), [e, se] = useState(null), ed = can("editor");
  useEffect(() => { ss(-1); sf(""); }, [net]);
  const raw = s.data && s.data.mode === "window" ? s.data : null, q = f.trim().toLowerCase();
  const d = useMemo(() => raw && { ...raw, at: ip ? raw.at : "", cells: raw.cells.map(c => { const n = raw.blocks[c.b].net, hit = (!q || [c.ip, c.name, c.mac, c.vendor, c.dev, ...(c.names || []), ...(c.ptr || []), ...Object.values(c.plan || {}), role(c, raw.v), n && [n.name, n.customer, n.contact, vlanOf(n), n.vlan_name].join(" ")].join(" ").toLowerCase().includes(q)) && (only === "all" || (only === "used") === (busy(c) || !!c.edge)); return hit ? c : { ...c, dim: true }; }) }, [raw, q, only, ip]);
  const openNet = n => go(at(n)), create = cidr => se({ net: { net: cidr } });
  const first = d ? Math.max(0, d.at ? d.cells.find(c => c.ip === d.at)?.b ?? 0 : d.blocks.findIndex(b => b.kind === "net")) : 0, x = d && { d, f: q, only, sel: sel >= 0 && sel < d.blocks.length ? sel : first, setSel: ss, open: c => openHost(c.ip), openNet, create, edit: n => se({ net: n }), ed };
  const [on, card] = useHover(i => d?.cells[i] && html`<${Hover} x=${x} i=${i}/>`), look = lookOf();
  useEffect(() => { if (d?.at) document.querySelector(".ipam .here")?.scrollIntoView({ block: "center" }); }, [raw, look[0]]);
  if (s.error) return html`<div class="ipam stack"><div class="head"><div><a class="crumb" href="/ipam">${t("IP plan")}</a><h1 class="mono">${net}</h1></div><${Find}/></div><${State} s=${s}/></div>`;
  if (!s.data) return html`<${Load}/>`;
  const D = s.data, k = D.known, p = D.p, max = D.v === 4 ? 32 : 128, half = D.inside.filter(n => n.planned && +n.net.split("/")[1] === p + 1), later = D.inside.filter(n => n.planned);
  const drop = async (inside, title, text) => await confirm({ title, text, yes: t("Remove"), danger: true }) && send("remove", { net: D.net, inside }, t("Removed from the plan")).then(() => { if (!inside && !k?.auto?.name && !k?.live) go(D.over.length ? at(D.over[D.over.length - 1].net) : "/ipam"); }, fail);
  const pick = v => { const prefs = { ...S.me.prefs, ipam: v }; S.me.prefs = prefs; set({}); api("/me", { prefs }).catch(fail); };
  const info = { ...(k || { net: D.net, v: D.v, p }), first: D.first, last: D.last, size: k?.size ?? (D.v === 4 ? Math.max(1, 2 ** (32 - p) - (p < 31 ? 2 : 0)) : 0) };
  return html`<div class="ipam stack"><div class="head"><div><nav class="row wrap crumbs"><a class="crumb" href="/ipam?tab=nets">${t("Networks")}</a>${D.over.map(n => html`<a class="crumb mono" key=${n.net} href=${at(n.net)}>${n.net}</a>`)}</nav><h1><span class="mono">${D.net}</span>${k?.name ? html` <span class="ttl2">${k.name}</span>` : ""}</h1>${k?.note && html`<p>${k.note}</p>`}</div><${Find} cur=${D.net}/></div>
    <${Facts} n=${info} more=${[[t("In use"), D.used, ""], D.reverse && [t("Reverse zone"), html`<a href=${"/zones/" + D.reverse.id}>${D.reverse.name}</a>`, "tx"]]}/>
    ${read(k) && html`<p class="small dim from">${t("From MikroTik: {x}", { x: read(k) })}. ${t("They follow the router until you change them in Edit.")}</p>`}
    <div class="row wrap itools">${d && html`<div class="lsel"><${Sel} aria-label=${t("Look")} v=${look[0]} set=${pick} opts=${LOOKS.map(([a, n]) => [a, `${a}. ${n()}`])}/></div><div class="fbox"><${In} v=${f} set=${sf} aria-label=${t("Filter")} placeholder=${t("Filter by name, customer, VLAN or address")}/></div><${Seg} v=${only} set=${so} label=${t("Show")} opts=${[["all", t("All")], ["used", t("In use")], ["free", t("Free")]]}/>`}<span class="grow"></span>
      ${ed && html`<${Btn} icon=${k ? "pencil" : "plus"} onClick=${() => se({ net: k || { net: D.net } })}>${k ? t("Edit") : t("Add to the plan")}</${Btn}>${p < max - 1 && html`<${Btn} icon="layers" onClick=${() => se({ split: true })}>${t("Divide")}</${Btn}><${Btn} icon="search" onClick=${() => se({ free: true })}>${t("Find free space")}</${Btn}>`}${later.length ? html`<${Btn} icon="undo-2" onClick=${() => drop(true, t("Merge the networks inside {x}?", { x: D.net }), t("{n} networks inside are removed from the plan with their notes. DNS and routers do not change.", { n: later.length }))}>${t("Merge")}</${Btn}>` : null}${k?.planned && html`<${Btn} kind="quiet" icon="trash-2" label=${t("Remove from the plan")} cls="sq" onClick=${() => drop(false, t("Remove {x} from the plan?", { x: D.net }), t("Its name, VLAN and notes are forgotten. DNS and routers do not change."))}/>`}`}<${Btn} kind="quiet" cls="sq" icon="download" label=${t("Download as CSV")} onClick=${() => download("/api/ipam.csv?net=" + enc(D.net))}/></div>
    ${D.windows ? html`<${Windows} d=${D}/>` : null}
    ${d ? html`<div class=${"look look" + look[0]} ...${on}><${Look} x=${x} k=${look[0]}/></div><${Key} v=${D.v}/>${card}` : html`<div class="stack">${D.sections.map(y => html`<section class="panel pb stack-s" key=${y.net}><h2 class="mono">${y.net}</h2><${Tiles} s=${y} openNet=${openNet}/></section>`)}${D.more ? html`<${Note}><p>${t("Other sections with something in them: {n}. Open one by typing its address above.", { n: D.more })}</p></${Note}>` : null}</div>`}
    ${D.alone.length ? html`<section class="panel"><div class="ph"><h2>${t("Addresses standing alone")}</h2></div><p class="pb small dim">${t("Devices made these addresses themselves, there is nothing around them.")}</p>${html`<div class="tw"><table><tbody>${D.alone.map(c => html`<tr key=${c.ip} class="link" onClick=${() => openHost(c.ip)}><td class="mono"><button type="button" class="link mono">${c.ip}</button></td><td>${c.name}</td><td class="mono small">${c.mac || ""}</td><td class="small dim nw">${c.online ? t("online") : c.last ? ago(utc(c.last)) : ""}</td></tr>`)}</tbody></table></div>`}</section>` : null}
    ${e?.net && html`<${NetForm} n=${e.net} close=${() => se(null)} done=${(n, old) => old && old === D.net && n !== old && go(at(n), true)}/>`}${e?.split && html`<${SplitForm} net=${D.net} close=${() => se(null)}/>`}${e?.free && html`<${FreeForm} net=${D.net} close=${() => se(null)} create=${n => se({ net: { net: n } })}/>`}</div>`;
}
const last = v => { try { if (v) localStorage.ipam = v; return localStorage.ipam || ""; } catch { return v || ""; } };
/** Networks that are drawn on their own; smaller ones are parts of their picture. */
const sheets = nets => { const by = new Map(nets.map(n => [n.net, n])), whole = n => +n.net.split("/")[1] >= (n.v === 4 ? 24 : 64); return nets.filter(n => { for (let x = by.get(n.parent); x; x = by.get(x.parent)) if (whole(x)) return false; return true; }); };
/** Switching networks like sheets of a spreadsheet. */
function Sheets({ nets, cur, add }) {
  const by = new Map(nets.map(n => [n.net, n])), l = sheets(nets); let on = by.get(cur); while (on && !l.includes(on)) on = by.get(on.parent);
  useEffect(() => { const e = document.querySelector(".isheets [aria-current]"), p = e?.parentElement; if (p && p.scrollWidth > p.clientWidth) p.scrollLeft = e.offsetLeft - p.offsetLeft - 20; }, [on?.net]);
  return html`<nav class="isheets" aria-label=${t("Networks")}>${l.map(n => html`<a key=${n.net} href=${at(n.net)} style=${hue(n)} aria-current=${n === on ? "true" : undefined}><b class="cut">${n.name || n.customer || n.net}</b><span class="mono cut">${n.name || n.customer ? n.net : vlanOf(n) || t("In use: {n}", { n: n.used })}</span></a>`)}${can("editor") && html`<${Btn} kind="quiet" cls="sq" icon="plus" label=${t("New network")} onClick=${add}/>`}</nav>`;
}
export function Ipam({ q }) {
  const s = useApi(() => api("/ipam"), [S.rev, S.plan]), [nw, sn] = useState(false), nets = s.data?.nets || [], tab = q.net || !q.tab ? "plan" : q.tab;
  const drawn = n => +n.net.split("/")[1] >= (n.v === 4 ? 24 : 64), kept = last(), net = q.net || nets.find(n => n.net === kept)?.net || sheets(nets).filter(drawn).sort((a, b) => a.v - b.v || b.used - a.used)[0]?.net || nets[0]?.net;
  useEffect(() => { if (tab === "plan" && s.data && nets.some(n => n.net === net)) last(net); }, [tab, net, s.data]);
  return html`<div class="ipam stack"><${Tabs} v=${tab} set=${k => go("/ipam" + (k === "plan" ? "" : "?tab=" + k), true)} tabs=${[["plan", t("Plan")], ["nets", t("Networks")], ["vlans", "VLAN"]]}/>
    ${tab !== "plan" || s.data && !net ? html`<${Overview} q=${q} s=${s}/>` : html`<${State} s=${s}>${() => html`<${Sheets} nets=${nets} cur=${net} add=${() => sn(true)}/>`}</${State}>${net && html`<${Net} net=${net} ip=${q.net && q.at || ""} from=${q.net && q.from || ""} key=${net}/>`}`}
    ${nw && html`<${NetForm} n=${{}} close=${() => sn(false)} done=${n => go(at(n))}/>`}</div>`;
}
