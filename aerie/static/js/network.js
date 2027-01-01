// What MikroTik knows about the network, next to DNS. Read-only: buttons only open the record editor.
import { html, useState, useEffect, Ico, Btn, Type, In, Seg, Tabs, Empty, Note } from "./ui.js";
import { t, ago, nf } from "./i18n.js";
import { S, api, can, go, loadDhcp, openHost } from "./state.js";
import { openEditor } from "./editor.js";
import { ReadBtn, ScanBtn } from "./scan.js";
import { Wait, dhcpNow, wt } from "./pending.js";

export const utc = s => s && (s.endsWith("Z") ? s : s + "Z");
/** The name without its domain. A dot may also belong to the name, such as in Switch-2.5G-8: a domain ends with letters only. */
const short = s => { const h = s.trim().replace(/\.+$/, ""), i = h.indexOf("."); return i > 0 && /^([a-z0-9_-]+\.)*([a-z]{2,}|xn--[a-z0-9-]+)$/i.test(h.slice(i + 1)) ? h.slice(0, i) : h; };
/** A record name made from what a device calls itself. */
export const labelOf = l => { for (const s of [short(l.host), short(l.identity || ""), /\s/.test(l.comment.trim()) ? "" : l.comment]) { const x = s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").trim().replace(/[^A-Za-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63); if (x) return x; } return ""; };
const isV6 = ip => ip.includes(":");
/** Names of the VLANs (router interfaces) of a network, with the VLAN number unless the name already says it. */
export const segText = l => { const o = (l || []).map(s => s.vlan && !new RegExp(`(^|\\D)0*${s.vlan}(\\D|$)`).test(s.name) ? `${s.name} (VLAN ${s.vlan})` : s.name); return o.slice(0, 2).join(", ") + (o.length > 2 ? ` +${o.length - 2}` : ""); };
export const norm6 = s => { try { return new URL(`http://[${s}]/`).hostname.slice(1, -1); } catch { return s; } };
/** An IPv6 address as a number and back. */
export const big6 = ip => { const [a, b] = norm6(ip).split("::"), p = x => x ? x.split(":") : [], l = p(b); return [...p(a), ...(b === undefined ? [] : Array(8 - p(a).length - l.length).fill("0")), ...l].reduce((v, x) => (v << 16n) + BigInt("0x" + x), 0n); };
export const str6 = v => norm6(v.toString(16).padStart(32, "0").match(/.{4}/g).join(":"));
/** Opens the address with a suggested name; a full name is made relative to the zone it belongs to. */
export const addLease = (ip, name) => {
  const z = name?.includes(".") && S.zones.filter(x => x.type === "master" && !x.builtin && name.toLowerCase().endsWith("." + x.name.toLowerCase())).sort((a, b) => b.name.length - a.name.length)[0];
  openHost(ip, z ? name.slice(0, -z.name.length - 1) : name);
};
/** The device that uses an address, if the router knows exactly one. */
export const whois = ip => { const a = isV6(ip) ? norm6(ip) : ip, l = (S.dhcp?.devices || []).filter(d => d.ips.some(x => x.ip === a)); return l.length === 1 ? l[0] : null; };
/** Permanent IPv6 addresses of the device that already has this name. */
export const stable6 = fq => { const n = fq.replace(/\.$/, "").toLowerCase(); return [...new Set((S.dhcp?.devices || []).filter(d => !d.own && d.dns.some(x => x.toLowerCase() === n)).flatMap(d => d.ips.filter(x => x.v === 6 && x.kind !== "random" && !x.dns.length).map(x => x.ip)))].slice(0, 4); };

const editRec = async r => { try { const z = await api("/zones/" + r.zone_id), it = z.items.find(x => x.id === r.id); if (it) openEditor({ zone: z, item: { ...it, dispName: it.fqdn === z.name + "." ? "@" : it.name.endsWith(".") || it.inherits ? it.fqdn.slice(0, -z.name.length - 2) : it.name } }); } catch (e) { fail(e); } };
const Add = ({ ip, name, label }) => can("editor") ? html`<${Btn} cls="s" icon="plus" onClick=${() => addLease(ip, name)}>${label || t("Add to DNS")}</${Btn}>` : null;
const Edit = ({ r }) => can("editor") ? html`<${Btn} kind="quiet" cls="s sq" icon="pencil" label=${t("Edit {x}", { x: r.name })} onClick=${() => editRec(r)}/>` : null;
const Whole = ({ ip }) => can("editor") ? html`<${Btn} kind="quiet" cls="s sq" icon="pencil" label=${t("Edit {x}", { x: ip })} onClick=${() => openHost(ip)}/>` : null;
const Dot = ({ l }) => html`<i class=${"dot" + (l.online ? " on" : "")} title=${l.online ? t("online") : t("offline")}></i>`;
const Kind = ({ s }) => html`<${Ico} n=${s ? "lock" : "refresh-cw"} cls="lk"/>${s ? t("reservation") : t("dynamic")}`;
const seenAt = x => x.online ? t("online") : x.last ? ago(utc(x.last)) : t("not seen yet");
const KIND6 = () => ({ dhcpv6: "DHCPv6", own: t("router"), eui64: t("from MAC"), manual: t("set by hand"), random: t("temporary") });
const Search = ({ f, sf, k, sk, opts, count }) => html`<div class="filters"><${In} v=${f} set=${sf} placeholder=${t("Filter by address, name or MAC")} aria-label=${t("Filter")}/><${Seg} v=${k} set=${sk} label=${t("Show")} opts=${opts.map(([a, l]) => [a, `${l} ${nf(count(a))}`])}/></div>`;
const Names = ({ l }) => l.length ? l.map(n => html`<div class=${wt(n.wait)}><span class="nmx">${n.name || n}</span> <${Wait} w=${n.wait} short/></div>`) : html`<span class="tag faint">${t("not in DNS")}</span>`;
const Nothing = () => html`<${Empty}>${t("Nothing matches.")}</${Empty}>`;

export function Network({ q }) {
  const d = dhcpNow(S.dhcp), tab = q.tab || "devices";
  useEffect(() => { loadDhcp(); const i = setInterval(loadDhcp, 30000); return () => clearInterval(i); }, []);
  if (!d?.routers.length && !d?.devices.length) return html`<div class="head"><div><h1>${t("Network")}</h1></div></div><div class="panel"><${Empty}><p style="max-width:60ch">${t("Add your MikroTik to see devices, DHCP leases and IPv6 addresses next to DNS records, find free addresses and check names.")}</p>${can("admin") && html`<a class="btn primary" href="/settings?tab=mikrotik">${t("Connect MikroTik")}</a>`}<p>${t("Without a router you can at least scan the networks.")}</p><${ScanBtn}/></${Empty}></div>`;
  const six = d.prefixes.length || d.bindings.length || d.devices.some(x => x.ips.some(a => a.v === 6));
  return html`<div class="head"><div><h1>${t("Network")}</h1><p>${d.routers.map((r, i) => html`${i ? "; " : ""}${r.identity || r.name}${r.version && `, ${r.version}`}, ${r.last_ok ? t("read {d}", { d: ago(utc(r.last_ok)) }) : t("not read yet")}`)}</p></div><div class="row wrap"><${ScanBtn} label=${t("Scan networks")}/><${ReadBtn}/></div></div>
    ${d.routers.filter(r => r.error).map(r => html`<${Note} key=${r.id} icon="triangle-alert"><p><b>${r.name}</b>: ${t(r.error)}${r.last_ok && html` <span class="dim">${t("You see the last data that was read.")}</span>`}</p></${Note}>`)}
    <${Tabs} v=${tab} set=${k => go("/network?tab=" + k, true)} tabs=${[["devices", t("Devices")], d.routers.length && ["leases", t("DHCP leases")], six && ["ipv6", "IPv6"], d.routers.length && ["dns", t("DNS in MikroTik")]]}/>
    ${tab === "leases" ? html`<${Leases} d=${d}/>` : tab === "ipv6" ? html`<${Six} d=${d}/>` : tab === "dns" ? d.router_dns.map(r => html`<${RouterDns} r=${r} key=${r.router}/>`) : html`<${Devices} d=${d}/>`}`;
}

// -------------------------------------------------------------------- devices
/** Addresses under each other; what DHCP says about them stands in its own column in front. */
function Ips({ x }) {
  const [all, sa] = useState(false), tmp = x.ips.filter(a => a.kind === "random" && !a.dns.length), show = x.ips.filter(a => !tmp.includes(a)), l = all ? show.concat(tmp) : show.slice(0, show.length > 5 ? 4 : 5), rest = show.length - (all ? show.length : l.length);
  const mark = a => a.src.includes("dhcp") || a.src.includes("dhcpv6") ? html`<span title=${a.static ? t("DHCP reservation") : t("dynamic address from DHCP")}><${Ico} n=${a.static ? "lock" : "refresh-cw"} cls="lk"/></span>` : a.fixed ? html`<span title=${t("fixed ARP")}><${Ico} n="pin" cls="lk"/></span>` : html`<span></span>`;
  return html`<div class="ips">${l.map(a => html`${mark(a)}<button type="button" class=${"link" + (a.online ? "" : " faint")} onClick=${() => openHost(a.ip)}>${a.ip}</button>`)}${rest || tmp.length ? html`<span></span><button type="button" class="link small faint inui" onClick=${() => sa(!all)}>${all ? t("Show less") : [rest && t("{n} more addresses", { n: rest }), tmp.length && t("temporary IPv6: {n}", { n: tmp.length })].filter(Boolean).join(", ")}</button>` : null}</div>`;
}
/** The router has an address in every network, so it gets a card with one block per interface. */
function RouterCard({ x }) {
  const by = {}; x.ips.forEach(a => (by[a.iface || ""] ||= []).push(a));
  return html`<div class="panel"><div class="ph"><h2 class="row"><${Dot} l=${x}/>${x.host}</h2><span class="dim small">${[x.model, x.dns.join(", ")].filter(Boolean).join(", ")}</span></div><div class="ifs">${Object.entries(by).map(([k, l]) => html`<div key=${k}><b class="small cut" title=${k}>${segText([{ name: k || t("other"), vlan: l[0].vlan }])}</b>${l.map(a => html`<button type="button" class="link mono small" title=${a.dns.map(n => n.name).join("\n")} onClick=${() => openHost(a.ip)}>${a.ip}</button>`)}</div>`)}</div></div>`;
}
function Devices({ d }) {
  const [f, sf] = useState(""), [k, sk] = useState("all"), q = f.toLowerCase(), list = d.devices.filter(x => !x.own);
  const kinds = { all: () => true, online: x => x.online, none: x => !x.dns.length, six: x => x.ips.some(a => a.v === 6) };
  const rows = list.filter(x => kinds[k](x) && (!q || [x.mac, x.host, x.comment, x.identity, x.model, x.port, x.vendor, x.probe, x.title, ...x.services, ...x.dns, ...x.ips.map(a => a.ip)].join(" ").toLowerCase().includes(q)));
  const row = x => {
    const show = x.ips.filter(a => a.kind !== "random" || a.dns.length), local = a => a.v === 4 && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.ip);
    const four = !x.dns.length && show.find(local), six = x.dns.length && show.find(a => a.v === 6 && !a.dns.length && (a.kind !== "dhcpv6" || a.static));
    const title = x.host || x.identity || x.name, sub = [x.identity !== title && x.identity, x.comment !== title && x.comment, x.probe !== title && x.probe, x.title !== title && x.title, x.model || x.vendor !== title && x.vendor].filter(Boolean).filter((y, i, l) => l.indexOf(y) === i).join(", ");
    return html`<tr key=${x.key}><td class="ui"><div class="who"><${Dot} l=${x}/><div><b>${title}</b>${sub && html`<div class="small dim">${sub}</div>`}${x.mac && x.mac !== title && html`<div class="small faint"><span class="mono">${x.mac}</span>${x.random_mac && ` ${t("(random MAC)")}`}</div>`}</div></div></td>
      <td class="val"><${Ips} x=${x}/></td>
      <td class="val"><${Names} l=${x.names || x.dns}/></td><td class="ui small dim">${seenAt(x)}${x.port && html`<div class="faint">${t("port {p}", { p: x.port })}</div>`}${x.services.length ? html`<div class="faint" style="max-width:15rem">${x.services.join(", ")}</div>` : null}</td>
      <td class="acts">${four ? html`<${Add} ip=${four.ip} name=${labelOf(x)}/>` : six ? html`<${Add} ip=${six.ip} name=${x.dns[0]} label=${t("Add AAAA")}/>` : null}</td></tr>`;
  };
  return html`${!q && k === "all" ? d.devices.filter(x => x.own).map(x => html`<${RouterCard} x=${x} key=${x.key}/>`) : null}<div class="panel"><${Search} ...${{ f, sf, k, sk }} count=${a => list.filter(kinds[a]).length} opts=${[["all", t("All")], ["online", t("Online")], ["none", t("Not in DNS")], ["six", t("With IPv6")]]}/>
    <div class="legend" style="padding:.6rem .9rem 0"><span><${Ico} n="lock" cls="lk"/>${t("DHCP reservation")}</span><span><${Ico} n="refresh-cw" cls="lk"/>${t("dynamic address from DHCP")}</span></div>
    <div class="tw"><table class="rec leases devs"><thead><tr><th>${t("Device")}</th><th>${t("Addresses")}</th><th>${t("Name in DNS")}</th><th>${t("Seen")}</th><th></th></tr></thead><tbody>${rows.map(row)}</tbody></table></div>${!rows.length && html`<${Nothing}/>`}</div>`;
}

// --------------------------------------------------------------- IPv4 leases
const STATE = () => ({ match: [t("matches"), "good"], differs: [t("different name"), "warn"], unknown: [t("in DNS"), ""], none: [t("not in DNS"), "faint"] });
function Leases({ d }) {
  const [f, sf] = useState(""), [k, sk] = useState("all"), [net, sn] = useState("");
  const n = d.networks.find(x => x.address === net), v = s => s.split(".").reduce((x, y) => x * 256 + +y, 0);
  const inNet = ip => { if (!n) return true; const [a, m] = n.address.split("/"), z = 2 ** (32 - m); return Math.floor(v(ip) / z) === Math.floor(v(a) / z); };
  const base = d.leases.filter(l => inNet(l.ip)), kinds = { all: () => true, static: l => l.static, dynamic: l => !l.static, none: l => l.state === "none", differs: l => l.state === "differs" };
  const q = f.toLowerCase(), rows = base.filter(l => kinds[k](l) && (!q || [l.ip, l.host, l.mac, l.comment, ...l.dns.map(x => x.name)].join(" ").toLowerCase().includes(q)));
  const span = r => { const a = r[0].split("."), e = r[1].split("."); return r[0] === r[1] ? "." + a[3] : `.${a[3]} ${t("to")} .${e[3]}`; };
  return html`${d.networks.length ? html`<div class="dnets">${d.networks.map(x => html`<button type="button" key=${x.router + x.address} class="dnet" aria-pressed=${String(net === x.address)} onClick=${() => sn(net === x.address ? "" : x.address)}><span class="row between"><b class="mono">${x.address}</b>${x.comment && html`<span class="dim small cut">${x.comment}</span>`}</span>${segText(x.segments) && html`<span class="vl cut">${segText(x.segments)}</span>`}
      ${x.size ? html`<span class="usage" role="img" aria-label=${t("{u} of {s} addresses for dynamic devices used", { u: x.used, s: x.size })}><i class=${x.used / x.size > .9 ? "hot" : ""} style=${`width:${Math.min(100, x.used / x.size * 100)}%`}></i></span><span class="small dim num">${t("{u} of {s} used", { u: nf(x.used), s: nf(x.size) })}, ${x.ranges.map(span).join(", ")}</span>` : html`<span class="small dim">${t("reservations only")}</span>`}
      <span class="small faint">DNS ${x.dns.length ? x.dns.map((a, i) => html`${i ? ", " : ""}<span class="mono">${a}</span>`) : t("from the router")}</span></button>`)}</div>` : null}
    <div class="panel"><${Search} ...${{ f, sf, k, sk }} count=${a => base.filter(kinds[a]).length} opts=${[["all", t("All")], ["static", t("Reservations")], ["dynamic", t("Dynamic")], ["none", t("Not in DNS")], ["differs", t("Different name")]]}/>
    <div class="tw"><table class="rec leases"><thead><tr><th>${t("Address")}</th><th>${t("Device")}</th><th>${t("Name in DNS")}</th><th></th><th>MAC</th><th>${t("Lease")}</th><th></th></tr></thead><tbody>${rows.map(l => html`<tr key=${l.ip + l.mac}><td class="nm" style="min-width:8.5rem"><span class="row"><${Dot} l=${l}/><button type="button" class="link" onClick=${() => openHost(l.ip)}>${l.ip}</button></span></td><td class="ui">${l.host || html`<span class="faint">${t("no name")}</span>`}${l.comment && html`<div class="small dim">${l.comment}</div>`}</td><td class="val">${l.dns.length || l.gone?.length ? html`<${Names} l=${[...l.dns, ...(l.gone || [])]}/>` : null}</td><td class="ui"><span class=${"tag " + STATE()[l.state][1]}>${STATE()[l.state][0]}</span></td><td class="dim small">${l.mac}</td>
      <td class="ui small dim"><${Kind} s=${l.static}/>${l.blocked ? html`, <span class="bad">${t("blocked")}</span>` : ""}${!l.static && l.expires ? `, ${t("{d} left", { d: l.expires })}` : ""}</td><td class="acts">${l.dns.length ? html`<${Whole} ip=${l.ip}/>` : html`<${Add} ip=${l.ip} name=${labelOf(l)}/>`}</td></tr>`)}</tbody></table></div>${!rows.length && html`<${Nothing}/>`}</div>`;
}

// ----------------------------------------------------------------------- IPv6
function Six({ d }) {
  const [f, sf] = useState(""), [k, sk] = useState("perm"), q = f.toLowerCase(), pd = d.bindings.filter(b => b.prefix);
  const all = d.devices.flatMap(x => x.ips.filter(a => a.v === 6).map(a => ({ ...a, dev: x })));
  const kinds = { perm: a => a.kind !== "random" || a.dns.length, none: a => a.kind !== "random" && !a.dns.length, tmp: a => a.kind === "random", all: () => true };
  const rows = all.filter(a => kinds[k](a) && (!q || [a.ip, a.dev.name, a.dev.host, a.dev.mac, ...a.dns.map(n => n.name)].join(" ").toLowerCase().includes(q)));
  const how = p => [p.slaac && "SLAAC", (p.dhcp || p.managed) && (p.dhcp ? `DHCPv6 (${p.dhcp})` : "DHCPv6")].filter(Boolean).join(" + ") || t("addresses are not handed out");
  return html`${d.prefixes.length ? html`<div class="dnets">${d.prefixes.map(p => html`<div class="dnet flat" key=${p.router + p.address + p.interface}><b class="mono" style="overflow-wrap:anywhere">${p.address}</b><span class="small dim">${[segText(p.segments) || p.interface, p.comment, how(p)].filter(Boolean).join(", ")}</span>
      <span class="small faint" style="overflow-wrap:anywhere">DNS ${p.dns.length ? p.dns.map((a, i) => html`${i ? ", " : ""}<span class="mono">${a}</span>`) : p.router_dns ? t("from the router") : t("not announced")}</span></div>`)}</div>` : null}
    <div class="panel"><${Search} ...${{ f, sf, k, sk }} count=${a => all.filter(kinds[a]).length} opts=${[["perm", t("Permanent")], ["none", t("Not in DNS")], ["tmp", t("Temporary")], ["all", t("All")]]}/>
    <div class="tw"><table class="rec leases"><thead><tr><th>${t("Address")}</th><th>${t("Origin")}</th><th>${t("Device")}</th><th>${t("Name in DNS")}</th><th>${t("Seen")}</th><th></th></tr></thead><tbody>${rows.map(a => html`<tr key=${a.ip + a.dev.key}><td class="nm"><span class="row"><${Dot} l=${a}/><button type="button" class="link" onClick=${() => openHost(a.ip)}>${a.ip}</button></span></td><td class="ui"><span class="tag">${KIND6()[a.kind]}${a.kind === "dhcpv6" ? `, ${a.static ? t("reservation") : t("dynamic")}` : ""}</span></td><td class="ui">${a.dev.host || a.dev.identity || a.dev.name}${a.dev.mac && html`<div class="small faint mono">${a.dev.mac}</div>`}</td><td class="val"><${Names} l=${[...a.dns, ...(a.gone || [])]}/></td><td class="ui small dim">${seenAt(a)}</td>
      <td class="acts">${a.dns.length ? html`<${Whole} ip=${a.ip}/>` : a.kind !== "random" && html`<${Add} ip=${a.ip} name=${a.dev.dns[0] || labelOf(a.dev)}/>`}</td></tr>`)}</tbody></table></div>${!rows.length && html`<${Nothing}/>`}</div>
    ${pd.length ? html`<div class="panel"><div class="ph"><h2>${t("Delegated prefixes")}</h2></div><div class="tw"><table class="rec leases"><thead><tr><th>${t("Prefix")}</th><th>${t("Device")}</th><th>${t("Lease")}</th></tr></thead><tbody>${pd.map(b => html`<tr key=${b.address + b.duid}><td class="nm">${b.address}</td><td class="ui">${b.host || b.comment || html`<span class="mono small">${b.mac || b.duid}</span>`}</td><td class="ui small dim"><${Kind} s=${b.static}/>${b.expires ? `, ${t("{d} left", { d: b.expires })}` : ""}</td></tr>`)}</tbody></table></div></div>` : null}`;
}

// ------------------------------------------------------------ DNS in the router
function RouterDns({ r }) {
  const ST = { same: [t("same as here"), "good"], conflict: [t("differs from here"), "warn"], only: [t("missing here"), ""] }, up = [...r.servers, ...r.dynamic];
  const rows = [...r.entries].sort((a, b) => (a.state === "other") - (b.state === "other") || a.name.localeCompare(b.name));
  return html`<div class="panel"><div class="ph"><h2>${r.name}</h2></div><div class="pb stack-s"><dl class="kv"><dt>${t("Asks these servers")}</dt><dd class="mono">${up.length ? up.join(", ") : t("none")}</dd><dt>${t("Answers devices in the network")}</dt><dd>${r.remote ? t("yes") : t("no")}</dd></dl>
      ${r.entries.length ? html`<p class="dim small">${r.remote ? t("Devices that use the router as their DNS server get the entries below before anything from BIND.") : t("The router uses the entries below only for itself.")}</p>` : null}</div>
    ${rows.length ? html`<div class="tw"><table class="rec leases devs"><thead><tr><th>${t("Name")}</th><th>${t("Type")}</th><th>${t("Value in MikroTik")}</th><th>${t("Value here")}</th><th></th><th></th></tr></thead><tbody>${rows.map((e, i) => html`<tr key=${i + e.name}><td class="nm">${e.name}${e.sub && html`<div class="small faint inui">${t("and all names below")}</div>`}${e.regexp && html`<div class="small faint inui">${t("regular expression")}</div>`}</td><td class="ui"><${Type} v=${e.type}/></td><td class="val">${e.value}${e.dynamic && html`<div class="small faint inui">${t("added by the router")}</div>`}${e.comment && html`<div class="small dim inui">${e.comment}</div>`}</td><td class="val">${e.bind.map(x => html`<div>${x}</div>`)}</td><td class="ui">${ST[e.state] && html`<span class=${"tag " + ST[e.state][1]}>${ST[e.state][0]}</span>`}</td>
      <td class="acts">${e.record ? html`<${Edit} r=${{ ...e.record, name: e.name }}/>` : e.state === "only" && html`<${Add} ip=${e.value} name=${e.name}/>`}</td></tr>`)}</tbody></table></div>` : html`<${Empty}>${t("The router has no DNS entries of its own.")}</${Empty}>`}</div>`;
}
