// Ten ways to draw one network of the IP plan. All of them get the same data, so switching the look never changes what is shown.
import { html, useState, useEffect, Ico, Btn, Empty, toast, fail } from "./ui.js";
import { t, ago } from "./i18n.js";
import { S, api, set, go } from "./state.js";
import { utc } from "./network.js";
import { Wait, waiting, wt } from "./pending.js";

const HUE = { blue: "address", gold: "service", green: "text", violet: "alias", coral: "mail", pink: "security", teal: "dnssec" };
export const COLORS = Object.keys(HUE);
/** The colour of a network as a CSS variable. */
export const hue = n => `--c:var(--f-${HUE[n?.color ?? n] || "zone"})`;
export const titleOf = n => n ? n.name || n.customer || t("Unnamed network") : t("Free block");
export const vlanOf = n => n?.vlan ? `VLAN ${n.vlan}` : "";
const vlanText = n => n.vlan + (n.vlan_name && ![n.name, n.iface, vlanOf(n)].includes(n.vlan_name) ? ` ${n.vlan_name}` : "");
/** The second line about a network. */
const under = n => vlanOf(n) || (n.iface !== titleOf(n) ? n.iface : "");
/** The end of an address or network, which is what differs inside one map. */
export const tail = x => { if (!x.includes(":")) return "." + x.split(".").pop(); const y = x.split(":").pop(); return ":" + (!y || y[0] === "/" ? "0" + y : y); };
const no = ip => ip.includes(":") ? ip.split(":").pop() || "0" : ip.split(".").pop();
export const maskOf = p => [24, 16, 8, 0].map(s => (p ? (0xffffffff << (32 - p)) >>> 0 : 0) >>> s & 255).join(".");
export const role = (c, v) => c.edge === "net" ? "Network" : c.edge === "gw" ? "Gateway" : c.edge === "bc" ? v === 4 ? "Broadcast" : t("Last address") : "";
export const busy = c => c.st !== "free" && c.st !== "none";
/** A large IPv6 network is drawn in sections of 256 addresses; the section must not pretend to be the whole network. */
const cut = b => !!b.net && b.net.p < b.p;
const cidrOf = b => cut(b) ? b.net.net : b.cidr;
/** The whole picture is one network, so there is nothing to compare it with. */
const single = x => x.d.blocks.length === 1;
const used = b => b.net && b.net.v === 6 ? t("In use: {n}", { n: b.used }) : t("{a} of {b} in use", { a: b.used, b: Math.max(1, b.net && b.net.v === 4 && b.kind === "net" && b.n > 2 ? b.n - 2 : b.n) });
const share = b => Math.min(100, Math.round(100 * b.used / Math.max(1, b.n > 2 ? b.n - 2 : b.n)));
const Use = ({ b }) => b.net?.v === 6 ? null : html`<span class="use"><i style=${`width:${share(b)}%`}></i></span>`;
const Vlan = ({ n }) => n?.vlan ? html`<span class="vtag">${vlanOf(n)}</span>` : null;
const cellsOf = (x, b) => x.d.cells.slice(b.s, b.s + b.n);

export const Key = ({ v }) => html`<div class="ikey">${[["e-net", "N", "Network"], ["e-gw", "G", "Gateway"], ["e-bc", "B", v === 6 ? t("Last address") : "Broadcast"], ["st-dns", "", t("name in DNS")], ["st-dev", "", t("on the network")], ["st-res", "", t("reserved")], ["st-free", "", t("free")]].map(([k, l, n]) => html`<span><i class=${"ic " + k} style=${hue("blue")}>${l}</i>${n}</span>`)}${waiting().length ? ["new", "mod", "del"].map(w => html`<${Wait} w=${w}/>`) : null}</div>`;

/** One address as a square. */
const Cell = ({ x, c, bare }) => { const b = x.d.blocks[c.b]; return html`<button type="button" class=${`ic st-${c.st}${c.edge ? " e-" + c.edge : ""}${c.pool && c.st === "free" ? " pool" : ""}${c.dim ? " dim" : ""}${c.ip === x.d.at ? " here" : ""}${wt(c.wait)}`} style=${hue(b.net)} data-i=${c.i} aria-label=${[c.ip, role(c, x.d.v), c.name].filter(Boolean).join(" ")} onClick=${() => x.open(c)}>${bare ? "" : no(c.ip)}</button>`; };
/** How many addresses fit in one row, so that nothing has to scroll sideways. `need` is the width of one. */
function useFit(most, need, rest) {
  const fit = () => { const w = innerWidth - (innerWidth > 860 ? 300 : 32) - rest; let n = most; while (n > 8 && n * need > w) n /= 2; return n; }, [n, sn] = useState(fit);
  useEffect(() => { const f = () => sn(fit()); addEventListener("resize", f); return () => removeEventListener("resize", f); }, []);
  return n;
}
const Name = ({ x, b, cls = "" }) => b.net ? html`<button type="button" class=${"link ttl " + cls} onClick=${() => x.openNet(b.net.net)}>${titleOf(b.net)}</button>` : html`<span class=${"ttl " + cls}>${t("Free block")}</span>`;
const Make = ({ x, b }) => x.ed ? html`<${Btn} cls="s" icon="plus" onClick=${() => x.create(b.cidr)}>${t("Create a network")}</${Btn}>` : null;
const Warn = ({ b }) => b.kind === "free" && b.used ? html`<span class="tag warn">${t("{n} in use without a network", { n: b.used })}</span>` : null;
const Trio = ({ x, b }) => { const l = cellsOf(x, b).filter(c => c.edge), f = k => l.find(c => c.edge === k); return html`<span class="trio">${["net", "gw", "bc"].map(k => f(k) && html`<span title=${role(f(k), x.d.v)}><b>${k === "net" ? "N" : k === "gw" ? "G" : "B"}</b> ${tail(f(k).ip)}</span>`)}</span>`; };

// --------------------------------------------------------------- 1 the coloured sheet
const src = c => c.router ? t("router") : [c.names?.length || c.ptr?.length ? "DNS" : "", c.dhcp === "static" ? t("reservation") : c.dhcp ? "DHCP" : "", c.plan && !c.names?.length && !c.mac ? t("plan") : ""].filter(Boolean).join(", ") || (c.mac ? t("network") : "");
/** Which values nobody typed, they are read from routers and their DHCP servers. */
export const read = n => { const a = n?.auto || {}; return [["name", t("name")], ["vlan", "VLAN"], ["gateway", t("gateway")]].filter(([k]) => a[k] && !n.own?.includes(k)).map(([, l]) => l).join(", "); };
/** Rows like in a spreadsheet. What belongs to a whole network is in the band above its rows, columns are only about single addresses. */
export function Sheet({ x, blocks = x.d.blocks, short }) {
  const [open, so] = useState({}), label = { customer: t("Customer"), contact: t("Technical contact"), address: t("Contact address"), acl: t("ACL list"), speed: t("Speed") };
  const own = Object.keys(label).filter(k => blocks.some(b => cellsOf(x, b).some(c => c.plan?.[k])));
  const cols = [t("Address"), t("Name"), t("Source"), "MAC", ...own.map(k => label[k]), t("Seen")], out = [];
  const row = (c, b) => {
    const r = role(c, x.d.v), p = c.plan || {};
    out.push(html`<tr key=${c.ip} class=${`irow ${c.edge ? "e-" + c.edge : busy(c) ? "on" : ""}${c.ip === x.d.at ? " here" : ""}${wt(c.wait)}`} style=${hue(b.net)} onClick=${() => x.open(c)}><th scope="row"><button type="button" class="link mono">${c.ip}</button></th>
      <td><span class="sn">${r && html`<b>${r}</b>`}${c.name && html`<span class=${(c.names?.length ? "" : "soft") + (c.struck ? " gonex" : "")}>${c.name}</span>`}${c.wait === "mod" && c.gone.map(n => n !== c.name && html`<s class="soft">${n}</s>`)}${c.wait && html`<${Wait} w=${c.wait}/>`}${c.names?.length > 1 && html`<span class="soft">+${c.names.length - 1}</span>`}${p.state === "reserved" && html`<span class="soft">${t("reserved")}</span>`}${p.note && html`<i>${p.note}</i>`}</span></td>
      <td>${src(c)}</td><td class="mono">${c.mac || ""}</td>${own.map(k => html`<td>${p[k]}</td>`)}<td class="nw">${c.mac ? c.online ? html`<i class="dot on"></i> ${t("online")}` : c.last ? ago(utc(c.last)) : t("offline") : ""}</td></tr>`);
  };
  const band = b => {
    const n = b.net, from = read(n), facts = [n.vlan && ["VLAN", vlanText(n)], n.v === 4 && [t("Mask"), maskOf(n.p)], n.gateway && [t("Gateway"), n.gateway], ...Object.keys(label).map(k => n[k] && [label[k], n[k]])].filter(Boolean);
    out.push(html`<tr key=${"net " + b.cidr} class="band" style=${hue(n)}><td colspan=${cols.length}><div class="row wrap"><${Name} x=${x} b=${b}/><b class="mono">${n.net}</b>${facts.map(([a, v]) => html`<span><span class="dim">${a}</span> ${v}</span>`)}<span class="grow"></span>${from && html`<span class="small dim">${t("From MikroTik: {x}", { x: from })}</span>`}${x.ed && html`<${Btn} kind="quiet" cls="s sq" icon="pencil" label=${t("Edit {x}", { x: n.net })} onClick=${() => x.edit(n)}/>`}</div></td></tr>`);
  };
  const gap = (key, text, more) => out.push(html`<tr key=${key} class="gap"><td colspan=${cols.length}><div class="row wrap">${text}${more}</div></td></tr>`);
  for (const b of blocks) {
    const l = cellsOf(x, b).filter(c => !c.dim);
    if (b.kind === "free") { l.filter(busy).forEach(c => row(c, b)); if (!x.f && x.only !== "used") gap(b.cidr, html`<b class="mono">${b.cidr}</b><span>${t("Free block")}, ${t("{n} addresses", { n: b.n })}</span><${Warn} b=${b}/>`, html`<${Make} x=${x} b=${b}/>`); continue; }
    if (!short && l.length && !(single(x) && b.net.net === x.d.net)) band(b);
    // long runs of free IPv6 addresses say nothing, IPv4 is listed whole as people are used to
    for (let i = 0; i < l.length; i++) {
      let j = i; while (x.d.v === 6 && j < l.length && l[j].st === "free" && !l[j].edge && l[j].ip !== x.d.at) j++;
      const id = l[i].ip;
      if (j - i >= 6 && !open[id]) { gap("free " + id, html`<span class="mono">${id} ${t("to")} ${l[j - 1].ip}</span><span>${t("{n} free addresses", { n: j - i })}</span>`, html`<${Btn} kind="quiet" cls="s" onClick=${e => { e.stopPropagation(); so({ ...open, [id]: true }); }}>${t("Show")}</${Btn}>`); i = j - 1; }
      else { const e = open[id] ? j : i + 1; for (let k = i; k < e; k++) row(l[k], b); i = e - 1; }
    }
  }
  return html`<div class="tw sheet"><table><thead><tr>${cols.map(c => html`<th scope="col">${c}</th>`)}</tr></thead><tbody>${out}</tbody></table>${!out.length && html`<${Empty}>${t("Nothing matches.")}</${Empty}>`}</div>`;
}

// ------------------------------------------------------------ 2 map with a list of networks
const Square = ({ x, small }) => html`<div class=${"sq16" + (small ? " sm" : "")} style=${`--k:${Math.min(16, x.d.cells.length)}`}>${x.d.cells.map(c => html`<${Cell} key=${c.i} x=${x} c=${c}/>`)}</div>`;
const Bit = ({ x, c }) => html`<button type="button" class=${`bit st-${c.st}${c.edge ? " e-" + c.edge : ""}${c.ip === x.d.at ? " here" : ""}${wt(c.wait)}`} data-i=${c.i} onClick=${() => x.open(c)}><b class="mono">${tail(c.ip)}</b>${c.wait && html`<${Wait} w=${c.wait} short/>`}<span class=${"cut grow" + (c.struck ? " gonex" : "")}>${c.name || role(c, x.d.v) || c.mac}</span>${c.edge ? c.name && html`<em>${role(c, x.d.v)}</em>` : html`<em>${c.st === "dns" ? "DNS" : c.dhcp === "static" ? t("reservation") : c.dhcp ? "DHCP" : c.plan?.state === "reserved" ? t("reserved") : ""}</em>`}</button>`;
const Side = ({ x }) => html`<ul class="panel iside">${x.d.blocks.map(b => html`<li key=${b.cidr} class=${b.kind === "free" ? "none" : ""} style=${hue(b.net)}><i class="sw"></i><div class="grow"><div class="row between"><${Name} x=${x} b=${b} cls="cut"/><span class="mono small">${cidrOf(b)}</span></div><div class="row small dim">${b.net ? html`<span class="nw">${under(b.net) || used(b)}</span><${Use} b=${b}/>` : html`<span class="nw">${t("{n} addresses", { n: b.n })}</span><${Warn} b=${b}/><span class="grow"></span><${Make} x=${x} b=${b}/>`}</div></div></li>`)}</ul>`;
/** What is used in a network that is not divided, next to its map. */
const InUse = ({ x }) => { const l = x.d.cells.filter(c => !c.dim && (busy(c) || c.edge)); return html`<section class="panel inuse" style=${hue(x.d.blocks[0].net)}><div class="ph"><h2>${t("In use")}</h2><span class="small dim">${x.d.blocks[0].used}</span></div>${l.length ? html`<ul>${l.map(c => html`<li key=${c.ip}><${Bit} x=${x} c=${c}/></li>`)}</ul>` : html`<${Empty}>${t("Nothing matches.")}</${Empty}>`}</section>`; };
const Whole = ({ x }) => html`<div class="lsplit"><${Square} x=${x}/><${InUse} x=${x}/></div>`;
const Map16 = ({ x }) => single(x) && x.d.blocks[0].net ? html`<${Whole} x=${x}/>` : html`<div class="lsplit"><${Square} x=${x}/><${Side} x=${x}/></div>`;

// -------------------------------------------------- 3 blocks whose area is the number of addresses
const place = i => { let a = 0, b = 0; for (let k = 0; k < 4; k++) { a |= (i >> 2 * k & 1) << k; b |= (i >> 2 * k + 1 & 1) << k; } return [a, b]; };
export function Facts({ n, more }) {
  const l = [["Network", n.first || n.net.split("/")[0], ""], n.gateway && ["Gateway", n.gateway, "gw"], n.last && [n.v === 4 ? "Broadcast" : t("Last address"), n.last, ""], n.v === 4 && [t("Mask"), maskOf(n.p), ""], n.size ? [t("Usable addresses"), n.size, ""] : null, n.vlan && ["VLAN", vlanText(n), "c"], n.customer && [t("Customer"), n.customer, "tx"], n.contact && [t("Technical contact"), n.contact, "tx"], n.address && [t("Contact address"), n.address, "tx"], n.acl && [t("ACL list"), n.acl, "tx"], n.speed && [t("Speed"), n.speed, "tx"], n.iface && n.iface !== n.name && [t("Interface"), n.iface, "tx"], ...(more || [])].filter(Boolean);
  return html`<dl class="ifacts" style=${hue(n)}>${l.map(([a, b, c]) => html`<div><dt>${a}</dt><dd class=${c}>${b}</dd></div>`)}</dl>`;
}
const ends = (x, b) => { const l = cellsOf(x, b); return { ...b.net, first: l[0].edge === "net" ? l[0].ip : "", last: l[l.length - 1].edge === "bc" ? l[l.length - 1].ip : "" }; };
function Blocks({ x }) {
  if (single(x) && x.d.blocks[0].net) return html`<div class="stack-s"><p class="small dim">${t("The network is not divided, so there are no blocks to compare. Divide it and each part gets an area by its size.")}</p><${Whole} x=${x}/></div>`;
  const bits = x.d.window.bits, W = 2 ** Math.ceil(bits / 2), H = 2 ** Math.floor(bits / 2), s = x.d.blocks[x.sel];
  return html`<div class="lsplit"><div class="areas" style=${`aspect-ratio:${W}/${H}`}>${x.d.blocks.map((b, k) => {
    const [a, y] = place(b.s), m = Math.log2(b.n), w = 2 ** Math.ceil(m / 2), h = 2 ** Math.floor(m / 2);
    return html`<button type="button" key=${b.cidr} class=${"area" + (b.kind === "free" ? " none" : "")} aria-pressed=${String(k === x.sel)} style=${`${hue(b.net)};left:${a / W * 100}%;top:${y / H * 100}%;width:${w / W * 100}%;height:${h / H * 100}%`} onClick=${() => x.setSel(k)}><span class="ain"><b class="cut">${b.net ? titleOf(b.net) : t("Free block")}</b><span class="mono">${cut(b) ? "/" + b.net.p : tail(b.cidr)}</span><span class="a2">${b.net ? under(b.net) : t("{n} addresses", { n: b.n })}</span><span class="a3">${b.net ? used(b) : b.used ? t("{n} in use without a network", { n: b.used }) : ""}${b.net && html`<${Use} b=${b}/>`}</span></span></button>`;
  })}</div>${s && html`<section class="panel pb stack det" style=${hue(s.net)}>${s.net ? html`<div class="row wrap"><h2 class="grow">${titleOf(s.net)}</h2><${Vlan} n=${s.net}/></div><${Facts} n=${ends(x, s)}/>` : html`<h2>${t("Free block")}</h2><p class="mono">${s.cidr}</p><${Warn} b=${s}/>`}
    <div class="sq16 sm" style=${`--k:${s.n > 64 ? 16 : 8}`}>${cellsOf(x, s).map(c => html`<${Cell} key=${c.i} x=${x} c=${c}/>`)}</div><div class="row wrap">${s.net ? html`<${Btn} onClick=${() => x.openNet(s.net.net)}>${t("Open the network")}</${Btn}>${x.ed && html`<${Btn} icon="pencil" onClick=${() => x.edit(s.net)}>${t("Edit")}</${Btn}>`}` : html`<${Make} x=${x} b=${s}/>`}</div></section>`}</div>`;
}

// ------------------------------------------------------------------ 4 halves of halves
function Tree({ x }) {
  const max = x.d.v === 4 ? 32 : 128, P = max - x.d.window.bits, bl = x.d.blocks, Q = Math.max(...bl.map(b => b.p)), nodes = [];
  for (let p = P; p < Q; p++) { const n = 2 ** (max - p); let i = 0; while (i < bl.length) { if (bl[i].p <= p) { i++; continue; } const s = Math.floor(bl[i].s / n) * n; let j = i; while (j < bl.length && bl[j].s < s + n) j++; nodes.push({ p, s, i, j }); i = j; } }
  return html`<div class="tw"><div class="itree" style=${`--lv:${Q - P}`}>${nodes.map(n => { const cidr = `${x.d.cells[n.s].ip}/${n.p}`, k = x.d.inside.find(y => y.net === cidr) || x.d.net === cidr && x.d.known; return html`<button type="button" class="tnode" key=${cidr} style=${`grid-column:${n.p - P + 1};grid-row:${n.i + 1}/${n.j + 1}`} title=${[cidr, k && titleOf(k)].filter(Boolean).join("\n")} onClick=${() => x.openNet(cidr)}><b>/${n.p}</b><span>${tail(x.d.cells[n.s].ip)}</span></button>`; })}
    ${bl.map((b, i) => html`<div key=${b.cidr} class=${"tleaf" + (b.kind === "free" ? " none" : "")} style=${`${hue(b.net)};grid-column:${b.p - P + 1}/-1;grid-row:${i + 1};min-height:${b.net ? 42 : Math.max(42, Math.min(150, 34 + b.n))}px`}><b class="mono">${cut(b) ? "/" + b.net.p : tail(b.cidr)}</b><${Name} x=${x} b=${b} cls="cut"/>${b.net ? html`<span class="nw">${under(b.net)}</span><${Trio} x=${x} b=${b}/><span class="grow"></span><span class="nw small">${used(b)}</span><div class="sq16 tcells" style=${`--k:${Math.min(32, b.n)}`}>${cellsOf(x, b).map(c => html`<${Cell} key=${c.i} x=${x} c=${c}/>`)}</div>` : html`<span class="dim nw">${t("{n} addresses", { n: b.n })}</span><${Warn} b=${b}/><span class="grow"></span><${Make} x=${x} b=${b}/>`}</div>`)}</div></div>`;
}

// ------------------------------------------------------------------------ 5 cards
const Cards = ({ x }) => html`<div class=${"icards" + (single(x) ? " one" : "")}>${x.d.blocks.map(b => html`<article key=${b.cidr} class=${"icard" + (b.kind === "free" ? " none" : "")} style=${hue(b.net)}><header><h2 class="cut"><${Name} x=${x} b=${b}/></h2><b class="mono">${cidrOf(b)}</b></header><div class="in"><div class="row between small dim"><span class="cut">${b.net ? [vlanOf(b.net), b.net.customer].filter(Boolean).join(", ") || b.net.iface : t("available")}</span><span class="nw">${b.net ? used(b) : t("{n} addresses", { n: b.n })}</span></div>
  <div class="sq16 xs" style=${`--k:${b.n >= 16 ? 16 : 8}`}>${cellsOf(x, b).map(c => html`<${Cell} key=${c.i} x=${x} c=${c} bare=${b.n > 16 && !single(x)}/>`)}</div><div class="row wrap foot">${b.net ? html`<${Trio} x=${x} b=${b}/>` : html`<${Warn} b=${b}/><${Make} x=${x} b=${b}/>`}</div></div></article>`)}</div>`;

// ------------------------------------------------------------ 6 lanes of 32 addresses
function Lanes({ x }) {
  const N = Math.min(useFit(32, 31, 62), x.d.cells.length), rows = [...Array(x.d.cells.length / N).keys()];
  return html`<div class="tw"><div class="lanes" style=${`--k:${N}`}>${rows.map(r => { const a = r * N, e = a + N; return html`<div class="lane" key=${r}><span class="mono small dim">${tail(x.d.cells[a].ip)}</span>${x.d.blocks.filter(b => b.s < e && b.s + b.n > a).map(b => { const s = Math.max(b.s, a), n = Math.min(b.s + b.n, e) - s; if (b.s < a) return html`<div key=${b.cidr} class=${"lbar more" + (b.kind === "free" ? " none" : "")} style=${`${hue(b.net)};grid-column:${s - a + 2}/span ${n}`} title=${`${cidrOf(b)} ${titleOf(b.net)}`}></div>`; return html`<div key=${b.cidr} class=${"lbar" + (b.kind === "free" ? " none" : "")} style=${`${hue(b.net)};grid-column:${s - a + 2}/span ${n}`} title=${`${b.cidr} ${titleOf(b.net)}`}><${Name} x=${x} b=${b} cls="cut"/>${n > 4 && html`<span class="mono small">${cut(b) ? "/" + b.net.p : tail(b.cidr)}</span>`}${n > 11 && html`<span class="nw">${vlanOf(b.net)}</span>`}${n > 15 && html`<span class="grow"></span><span class="nw small">${b.net ? used(b) : html`<${Make} x=${x} b=${b}/>`}</span>`}</div>`; })}
    ${x.d.cells.slice(a, e).map((c, i) => html`<div key=${"c" + c.i} class="lc" style=${`grid-column:${i + 2}`}><${Cell} x=${x} c=${c}/></div>`)}</div>`; })}</div></div>`;
}

// ------------------------------------------------------------- 7 a board of networks
function Board({ x }) {
  const runs = b => { const o = []; for (const c of cellsOf(x, b)) { if (c.dim) continue; const f = !busy(c) && !c.edge, l = o[o.length - 1]; f && l?.run ? l.run.push(c) : o.push(f ? { run: [c] } : { c }); } return o; };
  return html`<div class=${"board" + (single(x) ? " one" : "")}>${x.d.blocks.map(b => html`<section key=${b.cidr} class=${"panel lane7" + (b.kind === "free" ? " none" : "")} style=${hue(b.net)}><div class="row between"><b class="cut"><${Name} x=${x} b=${b}/></b><${Vlan} n=${b.net}/></div><span class="mono small dim">${cidrOf(b)}</span>${b.net ? html`<${Use} b=${b}/>` : html`<span class="small dim">${t("{n} addresses", { n: b.n })}</span><${Warn} b=${b}/><div><${Make} x=${x} b=${b}/></div>`}
    ${runs(b).map(o => o.run ? b.net && html`<button type="button" class="brun" key=${o.run[0].ip} onClick=${() => x.open(o.run[0])}>${t("{n} free", { n: o.run.length })} <span class="mono">${tail(o.run[0].ip)}${o.run.length > 1 ? ` ${t("to")} ${tail(o.run[o.run.length - 1].ip)}` : ""}</span></button>` : html`<${Bit} key=${o.c.ip} x=${x} c=${o.c}/>`)}</section>`)}</div>`;
}

// --------------------------------------------------------------- 8 the map and the sheet
const Detail = ({ x, b }) => b ? html`<div class="stack-s det"><div class="row wrap" style=${hue(b.net)}><h2><${Name} x=${x} b=${b}/></h2><b class="mono">${cidrOf(b)}</b><${Vlan} n=${b.net}/><span class="grow"></span><span class="small dim">${b.net ? used(b) : ""}</span>${b.net && x.ed && html`<${Btn} kind="quiet" cls="s sq" icon="pencil" label=${t("Edit")} onClick=${() => x.edit(b.net)}/>`}</div><${Sheet} x=${x} blocks=${[b]} short/></div>` : null;
const MapSheet = ({ x }) => { const m = { ...x, open: c => c.b === x.sel ? x.open(c) : x.setSel(c.b) }; return html`<div class="lsplit even"><div class="stack-s"><${Square} x=${m} small/>${!single(x) && html`<p class="small dim">${t("Click a network in the map to see its rows.")}</p>`}</div><${Detail} x=${x} b=${x.d.blocks[x.sel]}/></div>`; };

// ------------------------------------------------------------- 9 the range around
/** Small networks of one section; the open one is outlined. */
export const Tiles = ({ s, cur, openNet }) => { const by = {}; s.tiles.forEach(y => by[y.k] = y); const base = s.net.split("/")[0], v6 = base.includes(":"), name = k => v6 ? (k ? k.toString(16) : "0") : s.tile === 24 ? +base.split(".")[2] + k : k;
  const cidr = k => { if (by[k]) return by[k].net; if (!v6) { const p = base.split("."); return `${p[0]}.${p[1]}.${+p[2] + k}.0/24`; } const p = base.split("::")[0].split(":"); while (p.length < 4) p.push("0"); p[3] = (parseInt(p[3], 16) + k).toString(16); return p.join(":") + "::/64"; };
  return html`<div class="itiles" style=${`--k:${Math.min(16, s.count)}`}>${[...Array(s.count).keys()].map(k => { const y = by[k], c = cidr(k), pc = y && !v6 ? Math.min(100, y.used / 2.54) : 0; return html`<button type="button" key=${k} class=${"itile" + (y ? y.color ? " on" : " some" : "") + (c === cur ? " here" : "")} style=${y?.color ? hue(y.color) : undefined} title=${[c, y?.name, y?.vlan && "VLAN " + y.vlan, y && t("In use: {n}", { n: y.used }), y?.subnets ? t("Networks inside: {n}", { n: y.subnets }) : ""].filter(Boolean).join("\n")} onClick=${() => openNet(c)}><b>${name(k)}</b>${y && html`<span class="tn">${y.name || (y.subnets ? t("Networks inside: {n}", { n: y.subnets }) : vlanOf(y))}</span>${v6 ? html`<span class="small">${y.used || ""}</span>` : html`<span class="use"><i style=${`width:${pc}%`}></i></span>`}`}</button>`; })}</div>`; };
const Range = ({ x }) => html`<div class="stack"><${Tiles} s=${x.d.around} cur=${x.d.around.tiles.find(y => y.net === x.d.net)?.net || x.d.net} openNet=${x.openNet}/>${!single(x) && html`<section class="panel pb stack-s"><h2 class="mono">${x.d.window.net}</h2><div class="istrip">${x.d.blocks.map((b, k) => html`<button type="button" key=${b.cidr} class=${b.kind === "free" ? "none" : ""} aria-pressed=${String(k === x.sel)} style=${`${hue(b.net)};flex:${b.n} 1 ${b.n < 16 ? 22 : 70}px`} title=${`${b.cidr} ${titleOf(b.net)}`} onClick=${() => x.setSel(k)}><b class="cut">${b.net ? titleOf(b.net) : t("Free block")}</b><span class="mono small">/${b.p}</span></button>`)}</div></section>`}<${Detail} x=${x} b=${x.d.blocks[x.sel]}/></div>`;

// ------------------------------------------------- 10 prefixes and rows of 16 addresses
function Rows16({ x }) {
  const N = Math.min(useFit(16, 34, 124), x.d.cells.length), rows = [...Array(x.d.cells.length / N).keys()], here = [...x.d.over, x.d.known].filter(Boolean).map(n => n.net);
  return html`<div class=${"l10" + (x.d.peers.length ? "" : " one")}>${x.d.peers.length ? html`<ul class="panel ipeers">${x.d.peers.map(n => html`<li key=${n.net}><button type="button" aria-current=${here.includes(n.net) ? "true" : undefined} style=${hue(n)} onClick=${() => x.openNet(n.net)}><i class="sw"></i><span class="grow"><span class="row between"><b class="cut">${titleOf(n)}</b><span class="small dim nw">${vlanOf(n)}</span></span><span class="mono small dim">${n.net}</span></span></button></li>`)}</ul>` : null}
    <div class="tw"><div class="r16" style=${`--k:${N}`}><span></span>${[...Array(N).keys()].map(i => html`<span class="mono small dim ctr">${x.d.v === 6 ? i.toString(16) : "+" + i}</span>`)}${rows.map(r => { const a = r * N, l = x.d.blocks.filter(b => b.s < a + N && b.s + b.n > a), b = l[0], start = b.s >= a; return html`<div class="rl" key=${"l" + r} style=${hue(l.length === 1 ? b.net : null)}>${l.length > 1 ? html`<span class="cut">${l.filter(y => y.net).map(y => titleOf(y.net)).join(", ") || t("Free block")}</span>` : start ? html`<${Name} x=${x} b=${b} cls="cut"/>` : null}<span class="mono small dim">${tail(x.d.cells[a].ip)}</span></div>${x.d.cells.slice(a, a + N).map(c => html`<${Cell} key=${c.i} x=${x} c=${c}/>`)}`; })}</div></div></div>`;
}

export const LOOKS = [
  ["1", () => t("Coloured sheet"), () => t("A row for each address like in a spreadsheet, each network has its colour and heading."), ({ x }) => html`<${Sheet} x=${x}/>`],
  ["2", () => t("Map 16 × 16"), () => t("All addresses at once with a list of networks next to them."), Map16],
  ["3", () => t("Blocks by size"), () => t("The area is the number of addresses, so free space is seen at once."), Blocks],
  ["4", () => t("Division tree"), () => t("From left to right, how the network is divided into halves."), Tree],
  ["5", () => t("Cards of networks"), () => t("Each network has its own card with addresses."), Cards],
  ["6", () => t("Lanes of 32 addresses"), () => t("Networks are coloured bars above their addresses."), Lanes],
  ["7", () => t("Board"), () => t("A column for each network, free addresses are folded."), Board],
  ["8", () => t("Map and sheet"), () => t("The map on the left, rows of the chosen network on the right."), MapSheet],
  ["9", () => t("Whole range"), () => t("All /24 or /64 networks around, the open one is divided below."), Range],
  ["10", () => t("Prefixes and rows of 16"), () => t("A list of networks and only 16 addresses in a row, made for IPv6."), Rows16]];
export const lookOf = () => LOOKS.find(l => l[0] === S.me?.look) || LOOKS[0];
export const Look = ({ x, k }) => { const V = (LOOKS.find(l => l[0] === k) || LOOKS[0])[3]; return html`<${V} x=${x}/>`; };

// ------------------------------------------------------- Settings: choosing the look
/** An invented network for the previews. */
function demo() {
  const N = [["0/28", "Management", 110, "blue", 9], ["16/28", "Alfa Trade", 120, "gold", 6], ["32/27", "Servers", 130, "green", 21], ["64/26", "Office", 140, "violet", 37], ["128/29", "Beta Print", 151, "coral", 4], ["136/29", "Gama Lab", 152, "pink", 3], ["144/28"], ["160/27", "Guests", 170, "teal", 14], ["192/28", "Phones", 180, "coral", 8], ["208/28"], ["224/27"]];
  const cells = [], blocks = N.map(([c, name, vlan, color, k], b) => {
    const [s, p] = c.split("/").map(Number), n = 2 ** (32 - p), net = name && { net: `10.20.30.${c}`, v: 4, p, name, vlan, color, customer: "", contact: "", size: n - 2, gateway: `10.20.30.${s + 1}`, iface: "" };
    for (let i = s; i < s + n; i++) { const d = i - s, on = net && d > 1 && d < n - 1 && (n < 32 ? d - 2 < k : (d * 7) % 10 < k / n * 10), dyn = vlan === 140 || vlan === 170; cells.push({ i, b, ip: `10.20.30.${i}`, st: !net ? "none" : on || d === 1 ? dyn ? d % 5 ? "dev" : "res" : "dns" : "free", edge: !net ? "" : d === 0 ? "net" : d === 1 ? "gw" : d === n - 1 ? "bc" : "", name: on ? `${dyn ? "pc" : "srv"}-${d}` : "", names: on && !dyn ? ["x"] : [], ptr: [], mac: on ? `02:00:5E:00:00:${i.toString(16).padStart(2, "0").toUpperCase()}` : "", online: true }); }
    return { cidr: `10.20.30.${c}`, s, n, p, kind: net ? "net" : "free", net: net || null, used: net ? k : 0 };
  });
  const nets = blocks.filter(b => b.net).map(b => b.net), T = { 0: ["Core", "blue"], 1: ["Backbone", "blue"], 10: ["Prague", "green"], 11: ["Prague Wi-Fi", "teal"], 20: ["Ostrava", "violet"], 30: ["Brno", "gold"], 31: ["Store", "gold"], 50: ["Customers", "pink"], 51: ["Customers", "pink"], 100: ["Data centre", "green"], 101: ["Backups", "green"] };
  return { net: "10.20.30.0/24", v: 4, p: 24, at: "", known: null, over: [], inside: nets, peers: nets, window: { net: "10.20.30.0/24", bits: 8 }, blocks, cells, around: { net: "10.20.0.0/16", count: 256, tile: 24, tiles: Object.entries(T).map(([k, [name, color]]) => ({ k: +k, net: `10.20.${k}.0/24`, name, color, used: 60 + k * 1.5, subnets: 0 })) } };
}
export function LookSettings() {
  const [d] = useState(demo), cur = lookOf()[0], f = () => { }, x = { d, sel: 2, setSel: f, open: f, openNet: f, create: f, edit: f, ed: false, f: "", only: "all" };
  const pick = async k => { const was = S.me.look; S.me.look = k; set({}); try { await api("/ipam/look", { look: k }); toast(t("Saved")); } catch (e) { S.me.look = was; set({}); fail(e); } };
  return html`<section class="stack"><div><h2>${t("Look of the IP plan")}</h2><p class="dim">${t("One look for the whole application and everybody, it stays until it is changed here. The previews show an invented network.")}</p></div><div class="lpick" role="radiogroup" aria-label=${t("Look of the IP plan")}>${LOOKS.map(([k, name, text]) => html`<label key=${k} for=${"look" + k} class=${"lcard" + (k === cur ? " on" : "")}><span class="lprev" aria-hidden="true" inert><span><${Look} x=${x} k=${k}/></span></span><span class="row top"><input type="radio" name="look" id=${"look" + k} value=${k} checked=${k === cur} onChange=${() => pick(k)}/><span class="grow"><b>${k}. ${name()}</b>${k === "1" && html` <span class="tag">${t("default")}</span>`}<span class="small dim">${text()}</span></span></span></label>`)}</div><div><${Btn} icon="layers" onClick=${() => go("/ipam")}>${t("Open the IP plan")}</${Btn}></div></section>`;
}
