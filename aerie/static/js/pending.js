// Changes that wait for publishing, put over everything the server sends. The server knows published records only.
import { html, Ico } from "./ui.js";
import { t } from "./i18n.js";
import { S, api, set, subscribe, isPublic, zoneById } from "./state.js";
import { reverseName, ip6 } from "./rr.js";
import { big6, str6, norm6 } from "./network.js";

export const low = s => (s || "").toLowerCase().replace(/\.$/, "");
const bare = s => (s || "").replace(/\.$/, ""), full = (n, z) => n === "@" || !n ? z : n.endsWith(".") ? bare(n) : `${n}.${z}`;
/** The address a name in a reverse zone stands for, or "". */
export const revOf = fqdn => {
  const p = low(fqdn).split(".");
  if (p.length === 6 && p[4] === "in-addr") return p.slice(0, 4).reverse().join(".");
  return p.length === 34 && p[32] === "ip6" && p.slice(0, 32).every(x => /^[0-9a-f]$/.test(x)) ? str6(BigInt("0x" + p.slice(0, 32).reverse().join(""))) : "";
};
const addrOf = r => r.rtype === "PTR" ? revOf(r.fqdn) : /^A+$/.test(r.rtype) ? ip6(r.rdata) ? norm6(r.rdata) : r.rdata.trim() : "";

// A draft says only which record is deleted or changed, so the published values are read once.
const asked = new Set(); let rev = -1;
subscribe(() => {
  if (!S.me) return;
  if (rev !== S.rev) { rev = S.rev; asked.clear(); }
  const ids = Object.entries(S.draft).filter(([k]) => !isPublic(k)).flatMap(x => x[1]).map(o => o.id).filter(i => i && !asked.has(i)); if (!ids.length) return;
  ids.forEach(i => asked.add(i));
  api("/published", { ids }).then(r => set({ olds: { ...S.olds, ...Object.fromEntries(r.records.map(x => [x.id, x])) } }), () => ids.forEach(i => asked.delete(i)));
});

let seen = [], list = [];
/** The draft as a flat list. `wait` is new, mod or del; `gone` marks a published value that will disappear, also because it changes to another one. */
export function waiting() {
  if (seen[0] === S.draft && seen[1] === S.olds && seen[2] === S.zones && seen[3] === S.cloud) return list;
  seen = [S.draft, S.olds, S.zones, S.cloud]; list = [];
  for (const [zid, l] of Object.entries(S.draft)) {
    const z = zoneById(zid), cloud = isPublic(zid); if (!z) continue;
    for (const o of l) {
      const old = cloud ? o.base : o.id && S.olds[o.id], put = (wait, r, more) => { const p = { id: o.id || null, key: o.key, zone_id: z.id, zone: z.name, cloud, fqdn: bare(r.fqdn), rtype: r.rtype, rdata: r.rdata || "", comment: r.comment || "", ptr: r.rtype === "PTR", wait, ...more }; p.ip = addrOf(p); p.name = p.ptr ? bare(p.rdata) : p.fqdn; list.push(p); };
      if (o.op === "delete") { if (old) put("del", old, { gone: true }); continue; }
      const now = { ...o, fqdn: full(o.name, z.name) };
      if (o.op === "add") { put("new", now); continue; }
      const same = old && low(old.fqdn) === low(now.fqdn) && old.rdata === now.rdata; // only its TTL or comment changes
      if (old && !same) put("del", old, { gone: true, moved: true });
      put("mod", now, { same, was: old });
    }
  }
  return list;
}
const WORD = () => ({ new: ["plus", t("will be added")], mod: ["pencil", t("will be changed")], del: ["trash-2", t("will be deleted")] });
/** A badge that says what will happen to something after publishing. */
export const Wait = ({ w, short }) => { if (!w) return null; const [i, x] = WORD()[w]; return html`<span class=${"wb " + w} title=${`${x}, ${t("not published yet")}`}><${Ico} n=${i}/>${short ? html`<span class="sr">${x}</span>` : x}</span>`; };
export const wt = w => w ? " wt-" + w : "";
/** What happens to a place where names are: everything goes, everything is new, or something changes. */
const sum = (live, gone) => !live.length && gone.length ? "del" : live.length && live.every(x => x.wait === "new") && !gone.length ? "new" : gone.length || live.some(x => x.wait) ? "mod" : "";

/** Runs `f` again only when the data or the draft changed. */
const memo = f => { const m = new WeakMap(); return d => { if (!d) return d; const w = waiting(), c = m.get(d); if (c && c[0] === w) return c[1]; const r = w.length ? f(d, w) : d; m.set(d, [w, r]); return r; }; };
const placed = w => w.filter(p => p.ip && !p.same && !p.cloud).sort((a, b) => !!b.gone - !!a.gone); // first take away, then add

/** Address map: every address gets `gone` names and `wait`. */
export const mapNow = memo((d, w) => {
  const nets = new Map(d.nets.map(n => [n.net, n])), six = new Map((d.nets6 || []).map(n => [n.net, n])), mine = new Map(), blank = ip => ({ ip, a: [], ptr: [], dev: null });
  for (const p of placed(w)) {
    const v6 = p.ip.includes(":"), net = v6 ? str6(big6(p.ip) >> 64n << 64n) : p.ip.replace(/\.\d+$/, ""), all = v6 ? six : nets;
    if (!mine.has(net)) { const n = all.get(net); if (!n && p.gone) continue; const c = n ? { ...n, hosts: v6 ? [...n.hosts] : { ...n.hosts } } : { net, hosts: v6 ? [] : {}, segments: [], temporary: 0 }; all.set(net, c); mine.set(net, new Map()); }
    const n = all.get(net), done = mine.get(net), at = v6 ? n.hosts.findIndex(h => h.ip === p.ip) : p.ip.split(".").pop();
    let h = done.get(p.ip);
    if (!h) { const o = v6 ? n.hosts[at] : n.hosts[at]; if (!o && p.gone) continue; h = { ...(o || blank(p.ip)) }; h.a = [...h.a]; h.ptr = [...h.ptr]; h.gone = []; done.set(p.ip, h); if (v6 && at < 0) n.hosts.push(h); else n.hosts[at] = h; }
    const l = p.ptr ? h.ptr : h.a;
    if (p.gone) { const i = l.findIndex(x => x.id === p.id); if (i >= 0) h.gone.push({ ...l.splice(i, 1)[0], ptr: p.ptr }); } else l.push({ id: p.id, key: p.key, zone: p.zone_id, name: p.name, wait: p.wait });
  }
  for (const [net, m] of mine) { for (const h of m.values()) h.wait = sum([...h.a, ...h.ptr], h.gone); if (net.includes(":")) six.get(net).hosts.sort((a, b) => big6(a.ip) < big6(b.ip) ? -1 : 1); }
  return { ...d, nets: [...nets.values()], nets6: [...six.values()] };
});

/** Devices and leases: their names in DNS with the draft applied; `gone` are the names they lose. */
export const dhcpNow = memo((d, w) => {
  const by = new Map(); placed(w).filter(p => !p.ptr).forEach(p => by.set(p.ip, [...(by.get(p.ip) || []), p]));
  if (!by.size) return d;
  const fix = x => { const l = by.get(x.ip); if (!l) return x; const out = new Set(l.filter(p => p.gone).map(p => p.id)); return { ...x, dns: [...x.dns.filter(n => !out.has(n.id)), ...l.filter(p => !p.gone).map(p => ({ id: p.id, key: p.key, zone_id: p.zone_id, name: p.name, wait: p.wait }))], gone: x.dns.filter(n => out.has(n.id)).map(n => ({ ...n, wait: "del" })) }; };
  return {
    ...d,
    leases: d.leases.map(l => { const x = fix(l); return x === l ? l : { ...x, state: !x.dns.length ? "none" : l.state === "none" ? "unknown" : l.state }; }),
    devices: d.devices.map(v => {
      if (!v.ips.some(x => by.has(x.ip))) return v;
      const ips = v.ips.map(fix), names = new Map(), left = new Map();
      ips.forEach(x => { x.dns.forEach(n => { const k = low(n.name), o = names.get(k); if (!o || o.wait && !n.wait) names.set(k, n); }); (x.gone || []).forEach(n => left.set(low(n.name), n)); });
      return { ...v, ips, dns: [...names.values()].map(n => n.name), names: [...names.values(), ...[...left].filter(([k]) => !names.has(k)).map(([, n]) => n)] };
    })
  };
});

/** One cell of the IP plan. */
export function cellNow(c) {
  const l = placed(waiting()).filter(p => p.ip === c.ip); if (!l.length) return c;
  const a = [...(c.names || [])], ptr = [...(c.ptr || [])], gone = [], live = [], was = a[0] || ptr[0], fromDns = !c.name || was && low(c.name) === low(was);
  for (const p of l) { const n = p.ptr ? ptr : a; if (p.gone) { const i = n.findIndex(x => low(x) === low(p.name)); if (i >= 0) gone.push(...n.splice(i, 1)); } else { n.push(p.name); live.push(p); } }
  const left = a.length + ptr.length, wait = sum([...live, ...Array(left - live.length).fill({})], gone), first = a[0] || ptr[0];
  return { ...c, names: a, ptr, gone, wait, st: left && (c.st === "free" || c.st === "none" || c.st === undefined) ? "dns" : c.st, name: fromDns ? first || gone[0] || c.name : c.name, struck: fromDns && !first && !!gone.length };
}

/** Results of the search: what the draft deletes or changes is marked, what it adds is found too. */
export function searchNow(q, found) {
  q = q.trim().toLowerCase(); if (q.length < 2) return [];
  const w = waiting(), by = new Map(w.filter(p => p.id).map(p => [p.id, p])), hit = p => [p.fqdn, p.rdata, p.comment, p.ip].join(" ").toLowerCase().includes(q); // the later piece is the new value
  const out = found.map(r => { const p = by.get(r.id); return p ? { ...r, fqdn: p.fqdn, rdata: p.rdata, wait: p.wait, was: p.was && !p.same ? p.was : null } : r; }), have = new Set(found.map(r => r.id));
  return [...w.filter(p => !p.gone && !(p.id && have.has(p.id)) && hit(p)), ...out];
}

/** Changes that wait in a network, also in its parts that are not drawn now. */
export function WaitList({ has, open }) {
  const by = new Map(); placed(waiting()).filter(p => has(p.ip)).forEach(p => by.set(p.ip, [...(by.get(p.ip) || []), p])); if (!by.size) return null;
  const l = [...by].slice(0, 24);
  return html`<div class="waits" role="status"><b class="small">${t("Waiting for publishing:")}</b>${l.map(([ip, x]) => { const live = x.filter(p => !p.gone), gone = x.filter(p => p.gone), w = !live.length ? "del" : !gone.length && live.every(p => p.wait === "new") ? "new" : "mod", p = live.find(y => !y.ptr) || live[0] || gone.find(y => !y.ptr) || gone[0]; return html`<button type="button" key=${ip} class=${"wchip" + wt(w)} onClick=${() => open(ip)}><${Wait} w=${w} short/><span class="mono">${ip}</span><span class="cut nmx">${p.name}</span></button>`; })}${by.size > l.length ? html`<span class="small dim">${t("and {n} more", { n: by.size - l.length })}</span>` : null}</div>`;
}
