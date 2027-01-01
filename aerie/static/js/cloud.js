// Public domains at Webglobe (domena.cz): connection, import, the page of a domain and publishing to the internet.
import { html, useState, useEffect, Ico, Btn, Field, In, Seg, Tabs, Layer, Empty, Note, State, Diff, Load, useApi, toast, fail, confirm, download } from "./ui.js";
import { t, tn, dt, ago, nf } from "./i18n.js";
import { S, api, set, go, can, ops, refresh, loadZone, clearDraft, publicOps, zoneById, translateError } from "./state.js";
import { utc } from "./network.js";
import { openEditor } from "./editor.js";
import { Records, NewTtl } from "./views.js";
import { History, published } from "./history.js";

const Pub = () => html`<span class="tag pubt"><${Ico} n="cloud"/>${t("public")}</span>`;
/** From a local zone to the public domain of the same name, and back. */
export const PublicLink = ({ z }) => { const p = S.cloud.zones.find(x => x.name === z.name.toLowerCase()); return p ? html`<p><a class="row" href=${"/zones/" + p.id}><${Ico} n="cloud"/>${t("The public version of this domain")}</a></p>` : null; };

// ------------------------------------------------------------------ list
export function PublicZones({ f }) {
  const [imp, si] = useState(false), c = S.cloud, l = c.zones.filter(z => !f || z.name.includes(f.toLowerCase()));
  return html`<section class="panel pubp"><div class="ph"><h2><${Ico} n="cloud"/> ${t("Public domains")}</h2>${can("admin") && (c.connected ? html`<${Btn} cls="s" icon="download" onClick=${() => si(true)}>${t("Import from Webglobe")}</${Btn}>` : html`<a class="btn s" href="/settings?tab=webglobe">${t("Connect Webglobe")}</a>`)}</div>
    ${!c.zones.length ? html`<${Empty}><p style="max-width:62ch">${c.connected ? t("Webglobe is connected. Import the domains whose public records you want to manage here.") : t("Domains kept at domena.cz or Webglobe can be managed here too, separately from this DNS server.")}</p></${Empty}>`
      : !l.length ? html`<${Empty}>${t("Nothing matches.")}</${Empty}>` : html`<div class="tw"><table><thead><tr><th style="width:42%">${t("Domain")}</th><th></th><th class="hide-s">${t("Last read")}</th><th style="text-align:right;width:7rem">${t("Records")}</th></tr></thead><tbody>${l.map(z => html`<tr class="link" key=${z.id} onClick=${e => e.target.closest("a") || go("/zones/" + z.id)}><td><span class="row"><${Ico} n="cloud" cls="faint"/><a href=${"/zones/" + z.id} style="color:inherit;text-decoration:none;font-weight:600;overflow-wrap:anywhere">${z.name}</a></span></td>
        <td><span class="slots">${z.error ? html`<span class="tag warn" title=${translateError(z.error)}>${t("cannot be read")}</span>` : null}${ops(z.id).length ? html`<span class="tag warn">${t("draft {n}", { n: ops(z.id).length })}</span>` : null}</span></td><td class="dim small hide-s">${ago(utc(z.read_at))}</td><td class="num dim" style="text-align:right">${nf(z.records)}</td></tr>`)}</tbody></table></div>`}
    ${imp && html`<${ImportDomains} close=${() => si(false)}/>`}</section>`;
}

export function ImportDomains({ close }) {
  const s = useApi(() => api("/cloud/domains")), [sel, ss] = useState(new Set()), [f, sf] = useState(""), [b, sb] = useState(false), [bad, se] = useState([]);
  const l = s.data?.domains || [], free = l.filter(d => !d.here), flip = id => ss(o => { const x = new Set(o); x.has(id) ? x.delete(id) : x.add(id); return x; }), see = l.filter(d => d.name.includes(f.trim().toLowerCase()));
  const run = async () => { sb(true); se([]); try { const r = await api("/cloud/import", { domains: [...sel] }); await refresh(); if (r.done.length) toast(t("Imported: {l}", { l: r.done.map(x => x.name).join(", ") })); if (r.failed.length) { se(r.failed); ss(new Set()); s.reload(); } else { close(); if (r.done.length === 1) go("/zones/" + r.done[0].id); } } catch (e) { fail(e); } sb(false); };
  return html`<${Layer} title=${t("Import from Webglobe")} width=${620} close=${close} foot=${html`<span class="grow small">${t("Import only reads. Nothing changes at Webglobe.")}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" icon="download" disabled=${b || !sel.size} onClick=${run}>${b ? t("Working") : t("Import {n}", { n: sel.size || "" })}</${Btn}>`}>
    ${bad.map(x => html`<${Note} kind="bad"><p><b>${x.name}</b>: ${translateError(x.error)}</p></${Note}>`)}
    <${State} s=${s}>${() => html`${l.length > 8 ? html`<${In} v=${f} set=${sf} placeholder=${t("Filter")} aria-label=${t("Filter")}/>` : null}${free.length > 1 ? html`<div><${Btn} cls="s" kind="quiet" onClick=${() => ss(new Set(sel.size === free.length ? [] : free.map(d => d.id)))}>${sel.size === free.length ? t("Select none") : t("Select all")}</${Btn}></div>` : null}
      <div class="wgl">${see.map(d => html`<label key=${d.id} class=${d.here ? "off" : sel.has(d.id) ? "on" : ""}><input type="checkbox" disabled=${!!d.here} checked=${!!d.here || sel.has(d.id)} onChange=${() => flip(d.id)}/><span class="grow"><b>${d.name}</b>${d.service ? html`<span class="small dim"> ${d.service}</span>` : null}</span>${d.here ? html`<span class="tag good">${t("imported")}</span>` : d.local ? html`<span class="tag" title=${t("This DNS server has a zone of the same name. Both stay separate.")}>${t("also a local zone")}</span>` : null}</label>`)}</div>${!l.length ? html`<${Empty}>${t("The account has no domains.")}</${Empty}>` : null}`}</${State}></${Layer}>`;
}

// ------------------------------------------------------------ one domain
export function PublicPage({ id, q }) {
  const s = useApi(() => loadZone(id), [id, S.rev]), z = s.data, tab = q.tab || "records", [b, sb] = useState(false);
  const read = async age => { if (!age) sb(true); try { const r = await api(`/cloud/${id.slice(1)}/read`, { age }); if (r.change) { toast(t("Changes made at Webglobe were loaded")); await refresh(); } else if (r.read) { s.reload(); if (!age) toast(t("The records are up to date.")); } } catch (e) { if (!age) fail(e); s.reload(); } sb(false); };
  useEffect(() => { read(120); }, [id]);
  return html`<${State} s=${s}>${() => html`<div class="head"><div><a class="crumb" href="/zones">${t("Zones")}</a><h1>${z.name}</h1><p class="row wrap"><${Pub}/><span>${t("Public DNS at Webglobe")}, ${t("read {d}", { d: ago(utc(z.read_at)) })}</span></p>${z.local ? html`<p><a class="row" href=${"/zones/" + z.local}><${Ico} n="globe"/>${t("The local zone of the same name")}</a></p>` : null}</div>
    <div class="row wrap"><${Btn} icon="refresh-cw" disabled=${b || !S.cloud.connected} onClick=${() => read(0)}>${b ? t("Working") : t("Read again")}</${Btn}><${Btn} icon="download" onClick=${() => download(`/api/cloud/${id.slice(1)}/export`)}>${t("Export")}</${Btn}>${z.editable && can("editor") && html`<${Btn} kind="primary" icon="plus" onClick=${() => openEditor({ zone: z })}>${t("New record")}</${Btn}>`}</div></div>
    ${z.error ? html`<${Note} kind="bad"><p><b>${t("The last reading failed, you see the older state.")}</b> ${translateError(z.error)}</p></${Note}>` : null}${z.moving ? html`<${Note}><p>${t("The domain is being transferred, its DNS cannot be changed now.")}</p></${Note}>` : !S.cloud.connected ? html`<${Note}><p>${t("Webglobe is not connected, so the records can only be viewed.")}</p></${Note}>` : null}
    <${Tabs} v=${tab} set=${k => go(`/zones/${id}?tab=${k}`, true)} tabs=${[["records", t("Records")], ["history", t("History")], ["about", t("Settings")]]}/>
    ${tab === "history" ? html`<${History} path=${"webglobe:" + z.name}/>` : tab === "about" ? html`<${About} z=${z} id=${id}/>` : html`<${Records} z=${z}/>`}`}</${State}>`;
}
function About({ z, id }) {
  const ds = z.dnssec, remove = async () => { if (!await confirm({ title: t("Remove {z} from Aerie?", { z: z.name }), text: t("Only the copy here is removed. The domain and its records at Webglobe stay as they are, and the history is kept."), yes: t("Remove"), danger: true })) return; try { await api(`/cloud/${id.slice(1)}/remove`, {}); clearDraft(id); await refresh(); go("/zones"); } catch (e) { fail(e); } };
  return html`${can("editor") && html`<${NewTtl} z=${z}/>`}<section class="panel"><div class="ph"><h2>${t("About the domain")}</h2></div><dl class="kv pb"><dt>${t("Name servers")}</dt><dd class="mono">${z.ns.join(", ") || "–"}</dd><dt>DNSSEC</dt><dd>${ds ? html`<span class="tag good"><${Ico} n="shield"/>${ds.status || t("on")}</span>` : t("off")}</dd>${ds?.dsset ? html`<dt>DS</dt><dd class="mono small" style="overflow-wrap:anywhere">${ds.dsset}</dd>` : null}<dt>${t("Record types")}</dt><dd>${z.types.join(", ")}</dd><dt>${t("Last read")}</dt><dd>${dt(utc(z.read_at))}</dd></dl></section>
    <${Note} icon="shield"><p>${t("Aerie writes only the records you change, one by one. Name servers of the domain, SOA and DNSSEC are changed only in the administration of Webglobe, because a mistake there would take the whole domain off the internet.")}</p></${Note}>
    ${can("admin") && html`<section class="panel"><div class="item"><div class="grow"><b>${t("Remove from Aerie")}</b><p class="dim small">${t("The domain itself stays at Webglobe without any change.")}</p></div><${Btn} kind="danger" icon="trash-2" onClick=${remove}>${t("Remove")}</${Btn}></div></section>`}`;
}

// -------------------------------------------------------------- publishing
const STOP = () => ({
  type: t("This record type is not edited here."), ns: t("Name servers of the whole domain are changed only at Webglobe."), moved: t("The record was changed or deleted at Webglobe meanwhile. Discard this change and make it again."), apex: t("The domain itself cannot be an alias (CNAME)."),
  cname: t("An alias (CNAME) cannot stand beside other records of the same name."), twice: t("The same record would be there twice.")
});
/** Why it cannot be published and what is suspicious about it. */
export const Objections = ({ p }) => html`${(p.stop || []).map(x => html`<${Note} kind="bad"><p><b class="mono">${x.name}</b><br/>${STOP()[x.code]}${x.now ? html`<br/><span class="dim">${t("Now there: {v}", { v: x.now })}</span>` : null}</p></${Note}>`)}
  ${(p.warn || []).map(x => html`<${Note}><p>${x.name ? html`<b class="mono">${x.name}</b><br/>` : null}${x.code === "private" ? t("{ip} is a private address. Nobody on the internet can reach it, it probably belongs to the local zone.", { ip: x.ip }) : t("It points to {x}, which has no public record.", { x: x.to })}</p></${Note}>`)}`;

/** A change of a large part of a public domain: a tick, the typed name and a last question. The server asks for the same. */
export const sureOf = (p, v) => p?.bulk ? { name: v?.name || "", code: p.bulk.code } : undefined;
export const isSure = (p, v) => !p?.bulk || !!v?.read && (v.name || "").trim().toLowerCase().replace(/\.$/, "") === p.zone;
export const Sure = ({ p, v = {}, set: put }) => p.bulk ? html`<div class="sureb"><div class="row top"><${Ico} n="triangle-alert" cls="bad"/><div class="grow stack-s"><b>${t("This changes a large part of the domain {z}", { z: p.zone })}</b>
  <p>${t("Deleted: {d}, changed: {c}, added: {a}. The domain now has {n} records.", { d: p.count.delete, c: p.count.set, a: p.count.add, n: p.bulk.total })} ${t("Web, mail and everything else on this domain can stop working for the whole internet.")}</p></div></div>
  <label class="row top"><input type="checkbox" checked=${!!v.read} onChange=${e => put({ ...v, read: e.target.checked })}/><span>${t("I have read the list of changes below and want all of them.")}</span></label>
  <${Field} label=${t("Type the name of the domain: {z}", { z: p.zone })}><${In} mono v=${v.name || ""} set=${x => put({ ...v, name: x })} autocomplete="off" disabled=${!v.read}/></${Field}></div>` : null;
export const lastAsk = l => !l.length || confirm({ title: t("Really rewrite the public DNS?"), text: t("Last question. {z}: the records change on the internet right after this.", { z: l.map(p => `${p.zone} (${p.count.delete} ${t("deleted")}, ${p.count.set} ${t("changed")}, ${p.count.add} ${t("added")})`).join(", ") }), yes: t("Yes, write it"), danger: true });
export const openPush = ids => set({ push: { ids, k: Date.now() } });
/** Review of changes that go to the internet. Every domain is published on its own. */
export function Push({ o, close }) {
  const [p, sp] = useState({}), [err, se] = useState({}), [msg, sm] = useState(""), [busy, sb] = useState(""), [n, again] = useState(0), [sure, su] = useState({}), ids = o.ids.filter(i => S.draft[i]);
  useEffect(() => { let on = true; sp({}); se({}); su({}); (async () => { for (const i of ids) { try { const r = await api(`/cloud/${i.slice(1)}/preview`, { ops: publicOps(i) }); if (!on) return; sp(x => ({ ...x, [i]: r })); } catch (e) { if (!on) return; se(x => ({ ...x, [i]: e.message })); } } })(); return () => { on = false; }; }, [n]);
  const ready = ids.length && ids.every(i => p[i]) && !Object.keys(err).length, stop = ids.some(i => p[i]?.stop.length), empty = ready && ids.every(i => !p[i].files.length);
  const held = ids.some(i => !isSure(p[i], sure[i]));
  const run = async () => {
    if (!await lastAsk(ids.map(i => p[i]).filter(x => x.bulk))) return;
    for (const i of ids.slice()) {
      sb(zoneById(i)?.name || i);
      try { const r = await api(`/cloud/${i.slice(1)}/publish`, { ops: publicOps(i), message: msg, sure: sureOf(p[i], sure[i]) }); clearDraft(i); if (!r.same) published(r, t("Published to the internet: {z}", { z: zoneById(i)?.name || i })); }
      catch (e) { se({ [i]: e.message }); sb(""); refresh(); return; }
    }
    close(); refresh();
  };
  return html`<${Layer} title=${t("Publish to the internet")} width=${920} close=${() => !busy && close()} foot=${html`<div class="grow"><${In} v=${msg} set=${sm} placeholder=${t("Note for the history (optional)")} aria-label=${t("Note for the history (optional)")} maxlength="300"/></div><${Btn} disabled=${!!busy} onClick=${close}>${t("Cancel")}</${Btn}>${empty && ids.length ? html`<${Btn} icon="trash-2" onClick=${() => { ids.forEach(clearDraft); close(); }}>${t("Discard changes")}</${Btn}>` : null}${!empty && Object.keys(err).length ? html`<${Btn} onClick=${() => again(n + 1)} icon="refresh-cw">${t("Check again")}</${Btn}>` : null}<${Btn} kind="primary" icon="cloud" disabled=${!ready || !!busy || stop || empty || held} onClick=${run}>${busy ? t("Publishing") : t("Publish to the internet")}</${Btn}>`}>
    <${Note} icon="cloud"><p>${t("These are live public records. They are compared with the present state at Webglobe and written one by one. When one of them fails, the finished ones are returned.")}</p></${Note}>
    ${ids.map(i => { const x = p[i], c = x?.count; return html`<section class="stack-s" key=${i}><div class="row wrap"><${Ico} n="cloud"/><h3>${zoneById(i)?.name || i}</h3>${c ? html`${c.add ? html`<span class="wb new"><${Ico} n="plus"/>${c.add} ${t("added")}</span>` : null}${c.set ? html`<span class="wb mod"><${Ico} n="pencil"/>${c.set} ${t("changed")}</span>` : null}${c.delete ? html`<span class="wb del"><${Ico} n="trash-2"/>${c.delete} ${t("deleted")}</span>` : null}` : null}</div>
      ${err[i] ? html`<${Note} kind="bad"><p style="white-space:pre-wrap">${err[i]}</p></${Note}>` : !x ? html`<${Load}/>` : html`<${Sure} p=${x} v=${sure[i]} set=${v => su(o => ({ ...o, [i]: v }))}/><${Objections} p=${x}/>${x.files.map(f => html`<${Diff} text=${f.diff}/>`)}${!x.files.length && !x.stop.length ? html`<p class="dim">${t("There is no difference to publish. The records at Webglobe already say the same, at most they are written in another way.")}</p>` : null}`}</section>`; })}${!ids.length ? html`<p class="dim">${t("There is no difference to publish.")}</p>` : null}</${Layer}>`;
}

// ---------------------------------------------------------------- settings
export function Webglobe() {
  const s = useApi(() => api("/cloud")), [ed, se] = useState(false), [imp, si] = useState(false);
  const off = async () => { if (!await confirm({ title: t("Disconnect Webglobe?"), text: t("The stored token is deleted. Imported domains stay here for viewing, and nothing changes at Webglobe."), yes: t("Disconnect"), danger: true })) return; try { await api("/cloud/disconnect", {}); } catch (e) { fail(e); } s.reload(); refresh(); };
  return html`<${State} s=${s}>${() => { const d = s.data; return html`<div class="panel"><div class="ph"><h2>Webglobe</h2>${!d.connected && !ed ? html`<${Btn} kind="primary" onClick=${() => se(true)}>${t("Connect")}</${Btn}>` : null}</div>
    ${d.connected ? html`<div class="item"><${Ico} n="circle-check" cls="good"/><div class="grow"><b>${t("Connected as {n}", { n: d.login })}</b><p class="small dim">${d.method === "token" ? t("with an API token") : t("with a password")}, <span class="mono">${d.url}</span></p></div><div class="row wrap"><${Btn} cls="s" icon="download" onClick=${() => si(true)}>${t("Import domains")}</${Btn}><${Btn} cls="s" icon="pencil" onClick=${() => se(true)}>${t("Change")}</${Btn}><${Btn} cls="s" kind="danger" onClick=${off}>${t("Disconnect")}</${Btn}></div></div>`
      : html`<div class="pb"><p class="dim" style="max-width:70ch">${t("Connect your account at domena.cz or Webglobe and manage public DNS records here, with the same editor, review and history as your own server.")}</p></div>`}
    ${d.zones.map(z => html`<a class="item plain" href=${"/zones/" + z.id} key=${z.id}><${Ico} n="cloud" cls="faint"/><div class="grow"><b>${z.name}</b>${z.error ? html`<p class="small warn">${translateError(z.error)}</p>` : null}</div><span class="dim small">${tn(z.records, "record")}, ${t("read {d}", { d: ago(utc(z.read_at)) })}</span></a>`)}</div>
    <section class="panel"><div class="ph"><h2>${t("How to get the token")}</h2></div><ol class="pb wgs"><li>${t("Sign in to the administration of Webglobe and create an API key for your user account.")}</li><li>${t("Add the public IP address of this server to the allowed addresses of the key. Without it the sign-in is refused.")}</li><li>${t("Enter your login name and the token here. The token is stored encrypted.")}</li></ol></section>
    <${Note} icon="shield"><p>${t("Aerie looks for changes every 15 minutes and only reads. It writes only when you publish, and only the records you changed.")}</p></${Note}>
    ${ed && html`<${Account} d=${d} close=${() => se(false)} done=${n => { se(false); toast(t("Connected. Domains in the account: {n}", { n })); s.reload(); refresh(); si(true); }}/>`}${imp && html`<${ImportDomains} close=${() => { si(false); s.reload(); }}/>`}`; }}</${State}>`;
}
function Account({ d, close, done }) {
  const [f, sf] = useState({ login: d.login, method: d.method, secret: "", url: d.url }), [b, sb] = useState(false), [err, se] = useState(""), [more, sm] = useState(d.url !== d.default), up = o => sf(x => ({ ...x, ...o }));
  const kept = d.connected && f.login === d.login && f.method === d.method && f.url === d.url;
  const run = async e => { e?.preventDefault(); sb(true); se(""); try { const r = await api("/cloud/connect", f); done(r.domains); } catch (x) { se(x.message); sb(false); } };
  return html`<${Layer} title=${t("Connect Webglobe")} width=${520} close=${close} foot=${html`<span class="grow small">${t("The sign-in is tried before saving.")}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${b || !f.login.trim() || !f.secret && !kept} onClick=${run}>${b ? t("Connecting") : t("Connect")}</${Btn}>`}><form class="stack" onSubmit=${run}>
    <${Field} label=${t("Login name")}><${In} v=${f.login} set=${x => up({ login: x })} data-focus/></${Field}>
    <div class="field"><span class="lab">${t("Sign in with")}</span><${Seg} label=${t("Sign in with")} v=${f.method} set=${x => up({ method: x, secret: "" })} opts=${[["token", t("API token")], ["password", t("Password")]]}/></div>
    <${Field} label=${f.method === "token" ? t("API token") : t("Password")} hint=${kept ? t("Leave empty to keep the stored one.") : f.method === "password" ? t("Works only for an account without two-step sign-in. A token is safer.") : ""}><input class="in" type="password" autocomplete="off" value=${f.secret} onInput=${e => up({ secret: e.target.value })}/></${Field}>
    ${more ? html`<${Field} label=${t("Address of the API")} hint=${t("Normally {u}", { u: d.default })}><${In} mono v=${f.url} set=${x => up({ url: x })}/></${Field}>` : html`<div><${Btn} kind="quiet" cls="s" onClick=${() => sm(true)}>${t("Different API address")}</${Btn}></div>`}
    ${err ? html`<${Note} kind="bad"><p>${err}</p></${Note}>` : null}<button type="submit" hidden></button></form></${Layer}>`;
}
