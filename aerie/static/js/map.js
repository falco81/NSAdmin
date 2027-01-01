// Address maps: an IPv4 /24 is drawn whole, an IPv6 /64 in sections of 256 addresses.
import { html, useState, useEffect, useRef, Ico, Btn, Type, In, Sel, Seg, Empty, State, useApi } from "./ui.js";
import { t, ago } from "./i18n.js";
import { S, api, go, can, openHost } from "./state.js";
import { openEditor } from "./editor.js";
import { useHover } from "./host.js";
import { ReadBtn, ScanBtn } from "./scan.js";
import { utc, segText, norm6, big6, str6 } from "./network.js";
import { ip6 } from "./rr.js";
import { Wait, WaitList, mapNow, waiting, wt } from "./pending.js";

/** The VLAN line; it stays empty when unknown, so the grids in a row line up. */
const Seg4 = ({ n }) => { const x = segText(n.segments); return html`<span class="vl cut" title=${[x, ...n.segments.map(a => a.comment)].filter(Boolean).join("\n")}>${x || "\u00a0"}</span>`; };
/** 256 addresses in 16 rows. `cls(i)`: 0 free, 1 name and reverse record, 2 only one of them, 3 only on the network, 4 the same with a dynamic address. */
const Mini = ({ cls }) => { const c = []; for (let i = 0; i < 256; i++) { const k = cls(i), o = k === 2 ? .75 : 0; c.push(html`<rect key=${i} x=${(i % 16) * 10 + 2 + o} y=${(i >> 4) * 10 + 2 + o} width=${8 - 2 * o} height=${8 - 2 * o} rx="1.6" class=${"cell" + k}/>`); } return html`<svg viewBox="0 0 162 162" aria-hidden="true">${c}</svg>`; };
const dns = h => !!h && !!(h.a.length || h.ptr.length || h.gone?.length);
export function NetGrid({ n, onClick, named }) {
  const cls = i => { const h = n.hosts[i], l = n.dhcp?.leases[i]; return h?.wait ? "-" + h.wait : h ? h.a.length && h.ptr.length ? 1 : 2 : l ? l.static ? 3 : 4 : n.dhcp?.arp[i] ? 3 : 0; };
  return html`<button type="button" class="net" onClick=${onClick} aria-label=${t("{n}: {k} addresses in use", { n: n.net + ".0/24", k: Object.keys(n.hosts).length })}><span class="row between"><span class="t">${n.net}</span><span class="faint small num">${Object.keys(n.hosts).length}</span></span>${named && html`<${Seg4} n=${n}/>`}<${Mini} cls=${cls}/></button>`;
}

// ------------------------------------------------------------- IPv6 sections
const state6 = h => !h ? 0 : h.wait ? "-" + h.wait : h.a.length && h.ptr.length ? 1 : dns(h) ? 2 : h.dev?.dhcp === "dynamic" ? 4 : 3;
const used6 = n => n.hosts.filter(dns).length;
const LOW = 64n, iid = ip => big6(ip) & ((1n << LOW) - 1n), LAST = (1n << 56n) - 1n;
/** Address number `i` of section `s` in a network. */
const at6 = (net, s, i) => str6(big6(net) + (s << 8n) + BigInt(i));
const tail = v => v ? str6(v) : "::0";
/** A /64 cannot be drawn whole. It is split into sections of 256 addresses: those with neighbours or a short number are worth a map,
 *  addresses that devices made up themselves stand alone somewhere in the middle of nothing and are kept together in `alone`. */
export function split6(n) {
  const m = new Map([[0n, []]]);
  for (const h of n.hosts) { const s = iid(h.ip) >> 8n; m.has(s) ? m.get(s).push(h) : m.set(s, [h]); }
  const alone = [], maps = [];
  for (const [s, l] of m) s === 0n || l.length > 1 || s < 1n << 24n ? maps.push([s, l]) : alone.push(...l);
  return { maps: maps.sort((a, b) => a[0] < b[0] ? -1 : 1), alone };
}
/** The section to start with: the one with the most addresses. */
const first6 = ({ maps, alone }) => { const b = maps.reduce((x, y) => y[1].length > x[1].length ? y : x); return b[1].length || !alone.length ? b[0] : "alone"; };
const byNo = l => { const o = {}; l.forEach(h => o[Number(iid(h.ip) & 255n)] = h); return o; };
const Mini6 = ({ hosts, alone }) => { const o = alone ? hosts : byNo(hosts); return html`<${Mini} cls=${i => state6(o[i])}/>`; };
export function NetGrid6({ n, onClick, named }) {
  const p = split6(n), v = first6(p), l = v === "alone" ? p.alone : p.maps.find(x => x[0] === v)[1], rest = n.hosts.length - l.length;
  return html`<button type="button" class="net six" onClick=${onClick} aria-label=${t("{n}: {k} addresses in use", { n: n.net + "/64", k: used6(n) })}><span class="row between"><span class="t cut" title=${n.net + "/64"}>${n.net}</span><span class="faint small num">${used6(n)}</span></span>${named && html`<${Seg4} n=${n}/>`}<${Mini6} hosts=${l} alone=${v === "alone"}/><span class="faint small">${rest ? t("{n} more elsewhere", { n: rest }) : "\u00a0"}</span></button>`;
}
export const Legend = () => html`<div class="legend">${S.dhcp?.devices.length ? html`<span><svg viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" rx="1.6" class="cell3"/></svg>${t("only on the network")}</span><span><svg viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" rx="1.6" class="cell4"/></svg>${t("only on the network, dynamic")}</span>` : null}<span><svg viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" rx="1.6" class="cell1"/></svg>${t("name and reverse record")}</span><span><svg viewBox="0 0 10 10"><rect x="1.75" y="1.75" width="6.5" height="6.5" rx="1.6" class="cell2"/></svg>${t("only one of them")}</span><span><svg viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" rx="1.6" class="cell0"/></svg>${t("free")}</span>${waiting().length ? ["new", "mod", "del"].map(w => html`<${Wait} w=${w}/>`) : null}</div>`;

/** What the address map shows when the pointer rests on a cell. */
function CellCard({ ip, h, l, d, pool }) {
  const A = ip.includes(":") ? "AAAA" : "A";
  const names = h ? h.a.map(x => x.name) : [], rev = h ? h.ptr.map(x => x.name) : [], up = l?.online || d?.online, kv = [l ? ["DHCP", html`<${Ico} n=${l.static ? "lock" : "refresh-cw"} cls="lk"/>${l.static ? t("reservation") : t("dynamic address")}`] : pool && ["DHCP", t("In a DHCP range")], (n => n && n !== (l?.mac || d?.mac) && [t("Device"), n])(d?.own ? t("router") : l?.host || l?.comment || d?.name), d?.vendor && [t("Made by"), d.vendor], (l?.mac || d?.mac) && ["MAC", html`<span class="mono">${l?.mac || d.mac}</span>`], d?.services?.length && [t("Services"), d.services.join(", ")], d && !up && d.last && [t("Seen"), ago(utc(d.last))]].filter(Boolean);
  return html`<div class="row between"><b class="mono">${ip}</b>${d || l ? html`<span class="small dim"><i class=${"dot" + (up ? " on" : "")}></i> ${up ? t("online") : t("offline")}</span>` : null}</div>
    ${h?.wait ? html`<div><${Wait} w=${h.wait}/></div>` : null}${h ? html`<ul>${h.a.slice(0, 8).map(n => html`<li class=${wt(n.wait)}><${Type} v=${A}/><span class="mono cut nmx">${n.name}</span></li>`)}${names.length > 8 && html`<li><span></span><span class="faint">+${names.length - 8}</span></li>`}${h.ptr.map(n => html`<li class=${wt(n.wait)}><${Type} v="PTR"/><span class="mono cut nmx">${n.name}</span></li>`)}${(h.gone || []).map(n => html`<li class="wt-del"><${Type} v=${n.ptr ? "PTR" : A}/><span class="mono cut nmx">${n.name}</span></li>`)}</ul>` : null}
    ${h && !names.length && h.wait !== "del" && html`<p class="small warn">${t("No name leads here.")}</p>`}${h && !rev.length && h.wait !== "del" && html`<p class="small warn">${t("There is no PTR record.")}</p>`}${!h && !d && !l && html`<p class="small dim">${pool ? t("Nobody has it now.") : t("Free, click to add a record")}</p>`}
    ${kv.length ? html`<dl>${kv.map(([x, y]) => html`<dt>${x}</dt><dd>${y}</dd>`)}</dl>` : null}`;
}
/** One address of the big map. `h` is what DNS knows, `l` the lease, `d` the device. */
function Cell({ i, ip, no, h, l, d, pool, zone, here }) {
  const up = l?.online || d?.online, nm = h?.a[0]?.name || h?.ptr[0]?.name || h?.gone?.[0]?.name || l?.host || l?.comment || d?.name || d?.mac || "", full = h && h.a.length && h.ptr.length;
  return html`<button type="button" class=${"addr" + (full ? " full" : h ? " half" : l || d ? " lent" + (l && !l.static ? " dyn" : "") : "") + (pool ? " pool" : "") + (here ? " here" : "") + wt(h?.wait)} data-i=${i} aria-label=${`${ip} ${nm}`} onClick=${() => openHost(ip)}><b><span class="no">${no}</span>${l ? html`<${Ico} n=${l.static ? "lock" : "refresh-cw"} cls="lk"/>` : null}${l || d ? html`<i class=${"dot" + (up ? " on" : "")}></i>` : null}${h?.wait ? html`<${Wait} w=${h.wait} short/>` : null}</b><span class="nmx">${zone && nm.toLowerCase().endsWith("." + zone) ? nm.slice(0, -zone.length - 1) : nm}</span>${h && h.a.length > 1 ? html`<em>+${h.a.length - 1}</em>` : null}</button>`;
}
/** What the buttons above the map show; `c` has h, l, d, pool and edge (an address nobody may use). */
const KEEP = { all: () => true, used: c => c.h || c.l || c.d, free: c => !c.h && !c.l && !c.d && !c.pool && !c.edge, res: c => c.l?.static, dyn: c => c.l && !c.l.static, unk: c => !c.h && (c.l || c.d) };
const words = c => [c.ip, ...(c.h ? [...c.h.a, ...c.h.ptr, ...(c.h.gone || [])] : []).map(x => x.name), c.l?.host, c.l?.comment, c.d?.name, c.d?.mac].join(" ").toLowerCase();
const Bar = ({ f, sf, only, so, dh, children }) => html`<div class="row wrap"><div style="flex:1 0 170px;max-width:300px"><${In} v=${f} set=${sf} placeholder=${t("Filter")} aria-label=${t("Filter")}/></div><${Seg} v=${only} set=${so} label=${t("Show")} opts=${[["all", t("All")], ["used", t("In use")], ["free", t("Free")], dh && ["res", t("Reservations")], dh && ["dyn", t("Dynamic")], dh && ["unk", t("Not in DNS")]].filter(Boolean)}/>${children}<span class="grow"></span><${Legend}/></div>`;
const Marks = ({ pool }) => html`<div class="legend"><span><${Ico} n="lock" cls="lk"/>${t("DHCP reservation")}</span><span><${Ico} n="refresh-cw" cls="lk"/>${t("dynamic address from DHCP")}</span><span><i class="dot on"></i>${t("online")}</span><span><i class="dot"></i>${t("offline")}</span>${pool && html`<span><i class="hatch"></i>${t("DHCP range")}</span>`}<a href="/network">${t("All devices")}</a></div>`;
const mainZone = () => S.zones.find(z => z.type === "master" && !z.builtin && !z.name.endsWith(".arpa"))?.name;
/** Scrolls to the address somebody asked for. */
const useHere = (ref, at) => useEffect(() => { if (at) ref.current?.querySelector(".here")?.scrollIntoView({ block: "center" }); }, [at]);

export function AddressGrid({ net, at }) {
  const s = useApi(() => api("/ipmap"), [S.rev]);
  return html`<${State} s=${s}>${() => html`<${Grid4} n=${mapNow(s.data).nets.find(x => x.net === net) || { net, hosts: {} }} at=${at}/>`}</${State}>`;
}
function Grid4({ n, at }) {
  const [f, sf] = useState(""), [only, so] = useState("all"), dh = n.dhcp, ref = useRef(), zone = mainZone(); useHere(ref, at);
  const cell = i => ({ i, no: i, ip: `${n.net}.${i}`, h: n.hosts[i], l: dh?.leases[i], d: dh?.arp[i], pool: !!dh?.pools.some(([a, b]) => i >= a && i <= b), edge: i === 0 || i === 255 });
  const [hov, card] = useHover(i => html`<${CellCard} ...${cell(i)}/>`), cells = [...Array(256).keys()].map(cell).filter(c => KEEP[only](c) && (!f || words(c).includes(f.toLowerCase())));
  return html`<div class="stack"><${Bar} ...${{ f, sf, only, so, dh }}/>${dh ? html`<${Marks} pool=${true}/>` : null}<div class="big" ref=${ref} ...${hov}>${cells.map(c => html`<${Cell} key=${c.i} ...${c} zone=${zone} here=${c.ip === at}/>`)}</div>${!cells.length && html`<${Empty}>${t("Nothing matches.")}</${Empty}>`}${card}</div>`;
}
export const net6 = z => /^([0-9a-f]\.){16}ip6\.arpa$/i.test(z.name) ? norm6(z.name.split(".").slice(0, 16).reverse().join("").match(/.{4}/g).join(":") + "::") : "";
export const Map6 = ({ net }) => { const s = useApi(() => api("/ipmap"), [S.rev]); return html`<${State} s=${s}>${() => html`<${Grid6} n=${mapNow(s.data).nets6.find(x => x.net === net) || { net, hosts: [] }}/>`}</${State}>`; };
const THUMBS = 23;
/** The IPv4 map for IPv6: thumbnails of sections where something is, and one section drawn whole. */
export function Grid6({ n, at }) {
  const [f, sf] = useState(""), [only, so] = useState("all"), [list, sl] = useState(false), [more, sm] = useState(false), ref = useRef(), zone = mainZone();
  const p = split6(n), [cur, sc] = useState(() => at ? iid(at) >> 8n : first6(p)), [opened, sop] = useState(() => at ? [iid(at) >> 8n] : []); useHere(ref, at);
  const alone = cur === "alone", dh = n.hosts.some(h => h.dev), q = f.trim().toLowerCase(), loose = alone || !!q;
  const open = s => { sc(s); sf(""); if (s !== "alone" && !opened.includes(s)) sop([...opened, s]); };
  // sections somebody opened stay among the thumbnails until the page is left
  const extra = opened.filter(s => !p.maps.some(m => m[0] === s)).map(s => [s, p.alone.filter(h => iid(h.ip) >> 8n === s)]), maps = [...p.maps, ...extra].sort((a, b) => a[0] < b[0] ? -1 : 1);
  const shown = more || maps.length <= THUMBS + 1 ? maps : maps.filter((m, i) => i < THUMBS || m[0] === cur), hosts = alone ? p.alone : maps.find(m => m[0] === cur)?.[1] || [], mine = byNo(alone ? [] : hosts);
  const wrap = (h, i, ip, no) => ({ i, ip, no, h: dns(h) ? h : null, d: h?.dev, l: h?.dev?.dhcp ? { static: h.dev.dhcp === "static", online: h.dev.online, host: h.dev.name, mac: h.dev.mac } : null });
  const cell = i => { const ip = at6(n.net, cur, i); return { ...wrap(mine[i], i, ip, ((Number(cur & 255n) << 8) + i).toString(16)), edge: cur === 0n && i === 0 }; };
  const all = loose ? (q ? n.hosts : hosts).map((h, i) => wrap(h, i, h.ip, tail(iid(h.ip)))) : [...Array(256).keys()].map(cell);
  const keep = loose && only === "free" ? "all" : only, cells = all.filter(c => KEEP[keep](c) && (!q || words(c).includes(q))), [hov, card] = useHover(i => all[i] && html`<${CellCard} ...${all[i]}/>`);
  const range = s => `${tail(s << 8n)} ${t("to")} ${tail((s << 8n) + 255n)}`;
  const seg = html`<${Seg} v=${list} set=${sl} label=${t("View")} opts=${[[false, t("Map")], [true, t("List")]]}/>`;
  if (list) return html`<div class="stack"><div class="row">${seg}</div><${List6} n=${n}/></div>`;
  return html`<div class="stack" ref=${ref}>
    <div class="secs">${shown.map(([s, l]) => html`<button type="button" class="net sec" key=${String(s)} aria-pressed=${String(!q && s === cur)} onClick=${() => open(s)}><span class="row between"><span class="t cut" title=${range(s)}>${tail(s << 8n)}</span><span class="faint small num">${l.length}</span></span><${Mini6} hosts=${l}/></button>`)}
      ${p.alone.length ? html`<button type="button" class="net sec" aria-pressed=${String(!q && alone)} onClick=${() => open("alone")}><span class="row between"><span class="cut small"><b>${t("On their own")}</b></span><span class="faint small num">${p.alone.length}</span></span><${Mini6} hosts=${p.alone} alone=${true}/></button>` : null}
      ${shown.length < maps.length && html`<${Btn} cls="s" onClick=${() => sm(true)}>${t("{n} more sections", { n: maps.length - shown.length })}</${Btn}>`}</div>
    <${Bar} ...${{ f, sf, only: keep, so, dh }}>${seg}</${Bar}>${dh ? html`<${Marks}/>` : null}
    <div class="row wrap sech">${q ? html`<h2>${t("Found in the whole network")}</h2>` : alone ? html`<div class="grow"><h2>${t("Addresses on their own")}</h2><p class="dim small">${t("Devices mostly make these up from their MAC address, so nothing else is near them.")}</p></div>` : html`<div class="grow"><h2 class="mono">${at6(n.net, cur, 0)}/120</h2><p class="dim small">${range(cur)}, ${t("{n} addresses in use.", { n: hosts.length })}</p></div>
      <${Btn} cls="s" disabled=${cur <= 0n} onClick=${() => open(cur - 1n)}>${t("Previous 256")}</${Btn}><${Btn} cls="s" disabled=${cur >= LAST} onClick=${() => open(cur + 1n)}>${t("Next 256")}</${Btn}>`}</div>
    <div class=${"big " + (loose ? "loose" : "hex")} ...${hov}>${cells.map(c => html`<${Cell} key=${c.ip} ...${c} zone=${zone} here=${c.ip === at}/>`)}</div>${!cells.length && html`<${Empty}>${t("Nothing matches.")}</${Empty}>`}${card}</div>`;
}
/** Addresses of one IPv6 network. */
export function List6({ n }) {
  const [f, sf] = useState(""), [k, sk] = useState("all"), q = f.toLowerCase(), ed = can("editor");
  const kinds = { all: () => true, half: h => dns(h) && !(h.a.length && h.ptr.length), none: h => state6(h) === 3 }, rows = n.hosts.filter(h => kinds[k](h) && (!q || [h.ip, h.dev?.name, h.dev?.mac, ...h.a.map(x => x.name), ...[...h.ptr, ...(h.gone || [])].map(x => x.name)].join(" ").toLowerCase().includes(q)));
  const col = (l, x, g = []) => l.length || g.length ? [...l, ...g.map(r => ({ ...r, wait: "del" }))].map(r => html`<div class=${wt(r.wait)}><span class="nmx">${r.name}</span> <${Wait} w=${r.wait} short/></div>`) : html`<span class="tag faint">${x}</span>`;
  return html`<div class="panel"><div class="filters"><${In} v=${f} set=${sf} placeholder=${t("Filter")} aria-label=${t("Filter")}/><${Seg} v=${k} set=${sk} label=${t("Show")} opts=${[["all", t("All")], ["half", t("Only one of them")], ["none", t("Not in DNS")]].map(([a, l]) => [a, `${l} ${n.hosts.filter(kinds[a]).length}`])}/><span class="grow"></span>${ed && html`<${Btn} icon="plus" onClick=${() => openEditor({ type: "AAAA", values: { ip: n.net } })}>${t("New record")}</${Btn}>`}</div>
    <div class="tw"><table class="rec leases"><thead><tr><th>${t("Address")}</th><th>${t("Name")}</th><th>${t("Reverse record")}</th><th>${t("Device")}</th><th></th></tr></thead><tbody>${rows.map(h => html`<tr key=${h.ip} class="link" onClick=${() => openHost(h.ip)}><td class="nm"><span class="row">${h.dev && html`<i class=${"dot" + (h.dev.online ? " on" : "")} title=${h.dev.online ? t("online") : t("offline")}></i>`}<button type="button" class="link">${h.ip}</button></span></td><td class="val">${col(h.a, t("no name"), h.gone?.filter(x => !x.ptr))}</td><td class="val">${col(h.ptr, t("missing"), h.gone?.filter(x => x.ptr))}</td><td class="ui small dim">${h.dev?.dhcp && html`<${Ico} n=${h.dev.dhcp === "static" ? "lock" : "refresh-cw"} cls="lk"/>`}${h.dev && (h.dev.own ? t("router") : h.dev.name || html`<span class="mono">${h.dev.mac}</span>`)}</td><td class="acts">${ed && !h.a.length && !h.dev?.own && html`<${Btn} cls="s" icon="plus" onClick=${() => openHost(h.ip)}>${t("Add to DNS")}</${Btn}>`}</td></tr>`)}</tbody></table></div>${!rows.length && html`<${Empty}>${n.hosts.length ? t("Nothing matches.") : t("No addresses yet.")}</${Empty}>`}</div>`;
}
/** Used means a DNS record, a lease or a device seen on the network; addresses in DHCP ranges are not offered as free. */
const usage = c => { let n = 0, f = 0; for (let i = 1; i < 255; i++) { const d = c?.dhcp; if (c?.hosts[i] || d?.leases[i] || d?.arp[i]) n++; else if (!d?.pools.some(([a, b]) => i >= a && i <= b)) f++; } return { n, f }; };
/** Turns what somebody typed into a full address: any IPv4 or IPv6, or ::something in the IPv6 network that is open. */
export function target(x, cur = "") {
  x = x.trim().replace(/^\[|\]$|\/\d+$/g, "").toLowerCase();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(x)) { const p = x.split(".").map(Number); return p.every(y => y < 256) ? { ip: p.join("."), net: p.slice(0, 3).join(".") } : null; }
  if (!/^[0-9a-f:]+$/.test(x) || !ip6(x)) return null;
  const v = big6(x); if (v >> LOW === 0n && !cur.includes(":")) return null;
  const ip = v >> LOW === 0n ? str6(big6(cur) + v) : str6(v); return { ip, net: str6(big6(ip) >> LOW << LOW) };
}
function GoTo({ cur }) {
  const [x, sx] = useState(""), [bad, sb] = useState(false);
  const run = e => { e.preventDefault(); const r = target(x, cur); if (!r) { sb(true); return; } go(`/addresses/${r.net}?at=${r.ip}`); };
  return html`<form class="row goto" onSubmit=${run}><div class="grow"><${In} mono v=${x} set=${v => { sx(v); sb(false); }} placeholder=${t("Go to address")} aria-label=${t("Go to address")} aria-invalid=${bad ? "true" : undefined} title=${cur.includes(":") ? t("Any address, or only its end such as ::1:20") : undefined}/>${bad && html`<div class="err small bad" role="alert">${t("This is not an IP address")}</div>`}</div><${Btn} type="submit" disabled=${!x.trim()}>${t("Show")}</${Btn}></form>`;
}
export function Addresses({ net, at: asked }) {
  const s = useApi(() => api("/ipmap"), [S.rev]);
  return html`<${State} s=${s}>${() => {
    const { nets: n, nets6: m } = mapNow(s.data), want = net && decodeURIComponent(net), goal = asked && target(asked), here = goal && goal.net === want ? goal.ip : "", cur = want || n[0]?.net || m[0]?.net, c = n.find(x => x.net === cur), c6 = cur?.includes(":") && m.find(x => x.net === cur); if (!cur) return html`<${Empty}>${t("No addresses yet.")}</${Empty}>`;
    const at = (c || c6)?.scan, scanned = at ? ` ${t("Scanned {d}.", { d: ago(utc(at)) })}` : "", pick = html`<div class="row wrap pickers"><${GoTo} cur=${cur} key=${cur + here}/>${(c || c6) && /:|^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(cur) && html`<${ScanBtn} nets=${[cur]} key=${cur}/>`}<${ReadBtn} label=${t("Read MikroTik")}/><div style="width:min(330px,100%)"><${Sel} aria-label=${t("Network")} v=${cur} set=${x => go("/addresses/" + x, true)} opts=${[...(c || c6 ? [] : [[cur, cur + (cur.includes(":") ? "/64" : ".0/24")]]), ...n.map(x => [x.net, `${x.net}.0/24${segText(x.segments) && `, ${segText(x.segments)}`} (${Object.keys(x.hosts).length})`]), ...m.map(x => [x.net, `${x.net}/64${segText(x.segments) && `, ${segText(x.segments)}`} (${used6(x)})`])]}/></div></div>`;
    if (cur.includes(":")) return html`<div class="head"><div><h1 style="overflow-wrap:anywhere">${cur}/64</h1><p>${c6 && segText(c6.segments) && html`<b>${segText(c6.segments)}</b>. `}${t("{n} addresses in use.", { n: c6 ? c6.hosts.length : 0 })} ${can("editor") ? t("Click an address to see it whole and edit it.") : ""} ${c6?.temporary ? t("Temporary addresses of devices are not listed: {n}.", { n: c6.temporary }) : ""}${scanned}</p></div>${pick}</div><${WaitList} has=${ip => ip.includes(":") && big6(ip) >> LOW === big6(cur) >> LOW} open=${ip => go(`/addresses/${cur}?at=${ip}`)}/><${Grid6} n=${c6 || { net: cur, hosts: [] }} at=${here} key=${cur + here}/>`;
    return html`<div class="head"><div><h1>${cur}.0/24</h1><p>${c && segText(c.segments) && html`<b>${segText(c.segments)}</b>. `}${t("{n} addresses in use, {f} free.", usage(c))} ${can("editor") ? t("Click an address to see it whole and edit it.") : ""}${scanned}</p></div>${pick}</div><${WaitList} has=${ip => ip.startsWith(cur + ".")} open=${ip => go(`/addresses/${cur}?at=${ip}`)}/><${AddressGrid} net=${cur} at=${here} key=${cur + here}/>`; }}</${State}>`;
}
