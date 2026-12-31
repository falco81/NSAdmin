// Deleting records: shows what else belongs to them and lets the user choose what goes too.
import { html, useState, useEffect, Ico, Btn, Type, Layer, Note, Load, toast } from "./ui.js";
import { t, tn } from "./i18n.js";
import { S, api, set, stage } from "./state.js";
import { full } from "./host.js";
import { reverseName, ip6 } from "./rr.js";
import { str6 } from "./network.js";

/** Asks before deleting; `done` runs after the records are in the draft. */
export const askDelete = (zone, items, done) => items.length && set({ del: { zone, items, done, k: Date.now() } });

const low = s => (s || "").toLowerCase().replace(/\.$/, ""), HOST = ["A", "AAAA", "CNAME"];
const canon = ip => { try { return ip6(ip) ? new URL(`http://[${ip}]/`).hostname.slice(1, -1) : ip.trim(); } catch { return ip; } };
const addrOf = r => /^A+$/.test(r.rtype) ? canon(r.rdata) : "";
/** A reverse record reads better as its address than as a name with 32 digits. */
const title = r => {
  const p = low(r.fqdn).split(".");
  if (r.rtype === "PTR" && p.length === 6 && p[4] === "in-addr") return p.slice(0, 4).reverse().join(".");
  return r.rtype === "PTR" && p.length === 34 && p[32] === "ip6" ? str6(BigInt("0x" + p.slice(0, 32).reverse().join(""))) : low(r.fqdn);
};
const Line = ({ r }) => html`<${Type} v=${r.rtype}/><span class="dv" title=${low(r.fqdn)}><b class="mono">${title(r)}</b><span class="mono dim">${r.rdata}</span></span>`;
const WHY = () => ({
  reverse: ["undo-2", t("Reverse records"), t("Without the name they would translate the address to something that no longer exists.")],
  forward: ["globe", t("The name of this address"), t("It works without the reverse record too.")],
  same: ["layers", t("Other records of the same name"), t("They work on their own. Delete them only if the whole name should go.")],
  under: ["key-round", t("Service records of this name"), t("Verifications and services written under the name.")],
  points: ["triangle-alert", t("Records that point to it"), t("The name will not exist any more, so these stop working.")]
});

/** The server knows published records only: takes out what the draft has already changed and adds what is new in it. */
function overlay(list, items) {
  const out = [], names = new Set(items.filter(i => i.rtype !== "PTR").map(i => low(i.fqdn))), mine = new Set(items.map(i => i.key || i.id));
  const staged = Object.entries(S.draft).flatMap(([z, l]) => l.map(o => ({ ...o, zone_id: +z }))), touched = new Map(staged.filter(o => o.id).map(o => [o.id, o]));
  for (const r of list) { const o = touched.get(r.id); if (!o || o.op === "update" && o.rdata === r.rdata && o.name === r.name) out.push(r); }
  const live = staged.filter(o => o.op !== "delete" && !mine.has(o.key || o.id) && !out.some(r => r.id === o.id && o.id)).map(o => { const zone = S.zones.find(z => z.id === o.zone_id)?.name; return zone && { ...o, zone, fqdn: full(o.name, zone) }; }).filter(Boolean);
  const reverseOf = (a, parent) => { const ip = addrOf(a); if (ip) for (const o of live) if (o.rtype === "PTR" && low(o.fqdn) === low(reverseName(ip)) && low(o.rdata) === low(a.fqdn) && !out.some(r => r.key === o.key && r.id === o.id)) out.push({ ...o, why: "reverse", of: low(a.fqdn), on: true, parent }); };
  items.forEach(i => reverseOf(i, null));
  for (const o of live) if (o.rtype !== "PTR" && o.rtype !== "SOA" && names.has(low(o.fqdn)) && low(o.fqdn) !== low(o.zone)) { out.push({ ...o, why: "same", of: low(o.fqdn), on: false, parent: null }); reverseOf(o, o.key || o.id); }
  return out;
}

export function DeleteRecords({ o, close }) {
  const z = o.zone, [list, sl] = useState(null), [err, se] = useState(""), [pick, sp] = useState({}), rk = r => r.key || r.id;
  useEffect(() => {
    const as = r => ({ id: r.id || null, zone: z.name, fqdn: full(r.dispName ?? r.name, z.name), rtype: r.rtype, rdata: r.rdata, key: r.key }), now = o.items.map(as);
    // a changed record belongs both to its published and to its new value
    const was = o.items.filter(r => r.was).map(r => ({ ...as(r.was), id: r.id }));
    api("/related", { items: [...now, ...was].map(({ key, ...x }) => x) }).then(r => sl(overlay(r.records, now)), e => { se(e.message); sl(overlay([], now)); });
  }, []);
  const l = list || [], on = r => pick[rk(r)] ?? r.on, flip = (r, v) => sp(p => ({ ...p, [rk(r)]: v }));
  const same = l.filter(r => r.why === "same"), alive = of => same.some(r => low(r.of) === low(of) && HOST.includes(r.rtype) && !on(r));
  const seen = l.filter(r => r.parent ? on(l.find(x => rk(x) === r.parent) || {}) : r.why !== "points" || !alive(r.of)); // what the current choice makes meaningful
  const go = seen.filter(on), n = o.items.length + go.length;
  const row = (r, sub) => html`<label class=${"dr" + (on(r) ? " on" : "") + (sub ? " sub" : "")} key=${rk(r)}><input type="checkbox" checked=${on(r)} onChange=${e => flip(r, e.target.checked)}/><${Line} r=${r}/></label>`;
  const doIt = () => { o.items.forEach(r => stage(z.id, { op: "delete", id: r.id, key: r.key })); go.forEach(r => stage(r.zone_id, { op: "delete", id: r.id, key: r.key })); close(); toast(t("Deleted in the draft: {n}. Publish it to make it happen.", { n: tn(n, "record") })); o.done?.(); };
  const show = o.items.slice(0, 6);
  return html`<${Layer} title=${o.items.length > 1 ? t("Delete the selected records?") : t("Delete this record?")} width=${680} cls="del" close=${close} foot=${html`<span class="grow small">${t("Nothing changes until you publish.")}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="danger" icon="trash-2" data-focus disabled=${!list} onClick=${doIt}>${t("Delete")} ${tn(n, "record")}</${Btn}>`}>
    <div class="dk">${show.map(r => html`<div class="dr"><${Ico} n="trash-2" cls="bad"/><${Line} r=${{ ...r, fqdn: full(r.dispName ?? r.name, z.name) }}/></div>`)}${o.items.length > show.length ? html`<p class="small dim">${t("and {n} more", { n: o.items.length - show.length })}</p>` : null}</div>
    ${!list ? html`<${Load}/>` : null}${err ? html`<${Note} kind="bad"><p>${t("Related records could not be found: {e}", { e: err })}</p></${Note}>` : null}
    ${list && !err && !seen.length ? html`<p class="hs good"><${Ico} n="circle-check"/>${t("No other record belongs to it.")}</p>` : null}
    ${seen.length ? html`<h3 class="dh">${t("What else should be deleted?")}</h3>` : null}
    ${Object.entries(WHY()).map(([k, [ic, title, hint]]) => { const g = seen.filter(r => r.why === k && !r.parent), all = g.every(on); return g.length ? html`<section class=${"dg " + k} key=${k}><header><${Ico} n=${ic}/><div class="grow"><b>${title}</b><p class="small dim">${hint}</p></div>${g.length > 1 && html`<${Btn} kind="quiet" cls="s" onClick=${() => sp(p => ({ ...p, ...Object.fromEntries(g.map(r => [rk(r), !all])) }))}>${all ? t("Select none") : t("Select all")}</${Btn}>`}</header>${g.map(r => [row(r), ...seen.filter(x => x.parent === rk(r)).map(x => row(x, true))])}</section>` : null; })}
  </${Layer}>`;
}
