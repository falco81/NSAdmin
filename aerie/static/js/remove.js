// Deleting records: shows what else belongs to them and lets the user choose what goes too.
import { html, useState, useEffect, Ico, Btn, Type, Layer, Note, Load, toast } from "./ui.js";
import { t, tn } from "./i18n.js";
import { S, api, set, stage, draftZones } from "./state.js";
import { full } from "./host.js";
import { str6 } from "./network.js";

/** Asks before deleting; `done` runs after the records are in the draft. */
export const askDelete = (zone, items, done) => items.length && set({ del: { zone, items, done, k: Date.now() } });

const low = s => (s || "").toLowerCase().replace(/\.$/, ""), HOST = ["A", "AAAA", "CNAME"];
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
  points: ["triangle-alert", t("Records that point to it"), t("The name will not exist any more, so these stop working."), t("The name keeps another address, so these will still work.")],
  address: ["network", t("Others on the same address"), t("Other names and reverse records of the address, each with everything that belongs to it.")],
  target: ["globe", t("Where it points"), t("Others may use it too. Delete it only if nobody needs it.")]
});

export function DeleteRecords({ o, close }) {
  const z = o.zone, [list, sl] = useState(null), [err, se] = useState(""), [pick, sp] = useState({});
  useEffect(() => {
    const as = r => ({ id: r.id || r.key, zone: z.name, fqdn: full(r.dispName ?? r.name, z.name), rtype: r.rtype, rdata: r.rdata }), now = o.items.map(as);
    // a changed record belongs both to its published and to its new value
    const was = o.items.filter(r => r.was).map(r => ({ ...as(r.was), id: r.id }));
    api("/related", { items: [...now, ...was], draft: z.cloud ? { [z.id]: S.draft[z.id] || [] } : Object.fromEntries(draftZones().map(k => [k, S.draft[k]])), cloud: z.cloud ? z.id : undefined }).then(r => sl(r.records), e => { se(e.message); sl([]); });
  }, []);
  const l = list || [], by = new Map(l.map(r => [r.id, r])), flip = (r, v) => sp(p => ({ ...p, [r.id]: v }));
  const on = r => pick[r.id] ?? (r.on && (!r.parent || on(by.get(r.parent)))); // what belongs to another offered record goes with it
  const alive = of => l.some(r => r.why === "same" && low(r.of) === low(of) && HOST.includes(r.rtype) && !on(r));
  const go = l.filter(on), n = o.items.length + go.length;
  const row = (r, d = 0) => [html`<label class=${"dr" + (on(r) ? " on" : "")} style=${d ? `padding-left:${.8 + 1.8 * d}rem` : ""} key=${r.id}><input type="checkbox" checked=${on(r)} onChange=${e => flip(r, e.target.checked)}/><${Line} r=${r}/></label>`, ...l.filter(x => x.parent === r.id).map(x => row(x, d + 1))];
  const doIt = () => { o.items.forEach(r => stage(z.id, { op: "delete", id: r.id, key: r.key })); go.forEach(r => stage(r.zone_id, { op: "delete", id: r.id, key: r.key })); close(); toast(t("Deleted in the draft: {n}. Publish it to make it happen.", { n: tn(n, "record") })); o.done?.(); };
  const show = o.items.slice(0, 6);
  return html`<${Layer} title=${o.items.length > 1 ? t("Delete the selected records?") : t("Delete this record?")} width=${680} cls="del" close=${close} foot=${html`<span class="grow small">${t("Nothing changes until you publish.")}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="danger" icon="trash-2" data-focus disabled=${!list} onClick=${doIt}>${t("Delete")} ${tn(n, "record")}</${Btn}>`}>
    <div class="dk">${show.map(r => html`<div class="dr"><${Ico} n="trash-2" cls="bad"/><${Line} r=${{ ...r, fqdn: full(r.dispName ?? r.name, z.name) }}/></div>`)}${o.items.length > show.length ? html`<p class="small dim">${t("and {n} more", { n: o.items.length - show.length })}</p>` : null}</div>
    ${!list ? html`<${Load}/>` : null}${err ? html`<${Note} kind="bad"><p>${t("Related records could not be found: {e}", { e: err })}</p></${Note}>` : null}
    ${list && !err && !l.length ? html`<p class="hs good"><${Ico} n="circle-check"/>${t("No other record belongs to it.")}</p>` : null}
    ${l.length ? html`<h3 class="dh">${t("What else should be deleted?")}</h3>` : null}
    ${Object.entries(WHY()).map(([k, [ic, title, hint, calm]]) => { const g = l.filter(r => r.why === k && !by.has(r.parent)), all = g.every(on); return g.length ? html`<section class=${"dg " + k} key=${k}><header><${Ico} n=${ic}/><div class="grow"><b>${title}</b><p class="small dim">${calm && g.every(r => alive(r.of)) ? calm : hint}</p></div>${g.length > 1 && html`<${Btn} kind="quiet" cls="s" onClick=${() => sp(p => ({ ...p, ...Object.fromEntries(g.map(r => [r.id, !all])) }))}>${all ? t("Select none") : t("Select all")}</${Btn}>`}</header>${g.map(r => row(r))}</section>` : null; })}
  </${Layer}>`;
}
