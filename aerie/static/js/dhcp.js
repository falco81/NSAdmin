// MikroTik: connection to routers. The data is shown in network.js.
import { html, useState, useEffect, Ico, Btn, Field, In, Sel, Check, Layer, Empty, Note, State, useApi, toast, fail, confirm, copy } from "./ui.js";
import { t, dt, ago, nf } from "./i18n.js";
import { api, loadDhcp } from "./state.js";
import { utc } from "./network.js";

const MODES = () => [["api-ssl", t("API over TLS (recommended)")], ["rest", t("REST over HTTPS, RouterOS 7")], ["api", t("API without encryption")]];
const PORT = { "api-ssl": 8729, rest: 443, api: 8728 };
const fp = s => (s || "").toUpperCase().match(/../g)?.join(":") || "";

// ------------------------------------------------------------------ settings
export function Mikrotik() {
  const s = useApi(() => api("/routers")), [ed, se] = useState(null);
  const read = async r => { try { const x = await api("/dhcp/read", { id: r.id }); x.errors.length ? fail(t(x.errors[0])) : toast(t("Data from the router was read")); } catch (e) { fail(e); } s.reload(); loadDhcp(); };
  return html`<${State} s=${s}>${() => html`<div class="panel"><div class="ph"><h2>MikroTik</h2><${Btn} icon="plus" onClick=${() => se({})}>${t("Add a router")}</${Btn}></div>
    ${s.data.routers.map(r => html`<div class="item" key=${r.id}><${Ico} n=${!r.enabled ? "circle-alert" : r.error ? "triangle-alert" : "circle-check"} cls=${!r.enabled ? "faint" : r.error ? "warn" : "good"}/><div class="grow stack-s"><p><b>${r.name}</b> <span class="dim small">${[r.identity !== r.name && r.identity, r.version].filter(Boolean).join(", ")}</span> ${!r.enabled && html`<span class="tag">${t("disabled")}</span>`}</p>
      <p class="small dim"><span class="mono">${r.host}:${r.port}</span>, ${MODES().find(m => m[0] === r.mode)[1]}, ${r.every ? t("every {n} min", { n: r.every }) : t("only by hand")}</p>
      ${r.counts && html`<p class="small dim">${COUNTS(r.counts)}, ${t("read {d}", { d: ago(utc(r.last_ok)) })}</p>`}
      ${r.error && html`<p class="warn small">${t(r.error)}</p>`}${(r.warnings || []).map(w => html`<p class="small faint">${w}</p>`)}<${Rights} l=${r.rights}/></div>
      <div class="row"><${Btn} cls="s" icon="refresh-cw" disabled=${!r.enabled} onClick=${() => read(r)}>${t("Read now")}</${Btn}><${Btn} cls="s" icon="pencil" onClick=${() => se(r)}>${t("Edit")}</${Btn}><${Btn} cls="s sq" kind="quiet" icon="trash-2" label=${t("Remove {x}", { x: r.name })} onClick=${async () => { if (await confirm({ title: t("Remove {z}?", { z: r.name }), text: t("The stored password and the data from the router are deleted. DNS records stay as they are."), yes: t("Delete"), danger: true })) { try { await api("/routers/" + r.id, { delete: true }); } catch (e) { fail(e); } s.reload(); loadDhcp(); } }}/></div></div>`)}
    ${!s.data.routers.length && html`<${Empty}><p style="max-width:60ch">${t("Add your MikroTik to see devices, DHCP leases and IPv6 addresses next to DNS records, find free addresses and check names.")}</p></${Empty}>`}</div>
    <${Note}><p>${t("Aerie only reads from the router. It never writes to it and never changes DNS by itself, new records are always created by you.")}</p></${Note}><${Guide}/>
    ${ed && html`<${RouterForm} r=${ed} close=${() => se(null)} done=${() => { se(null); s.reload(); loadDhcp(); }}/>`}`}</${State}>`;
}
const COUNTS = c => [t("DHCP leases: {n}", { n: nf(c.leases) }), t("ARP: {n}", { n: nf(c.arp) }), c.neighbors6 && t("IPv6 neighbours: {n}", { n: nf(c.neighbors6) }), c.bindings6 && t("DHCPv6 bindings: {n}", { n: nf(c.bindings6) }), c.dns_static && t("DNS entries: {n}", { n: nf(c.dns_static) })].filter(Boolean).join(", ");
const Rights = ({ l }) => l?.some(x => ["write", "policy"].includes(x)) ? html`<p class="warn small">${t("This account can also change the router ({l}). A read-only account is enough and safer.", { l: l.join(", ") })}</p>` : null;
function Guide() {
  const [src, ss] = useState("192.0.2.53"); useEffect(() => { api("/lookup", { name: location.hostname, type: "A" }).then(r => { const a = r.answer.find(x => x.type === "A"); if (a) ss(a.data); }, () => { }); }, []);
  const cmd = `/user group add name=dns-read policy=read,api
/user add name=aerie group=dns-read address=${src}/32 password="…"
/certificate add name=api-tls common-name=router days-valid=3650 key-usage=digital-signature,key-encipherment,tls-server
/certificate sign api-tls
/ip service set api-ssl certificate=api-tls address=${src}/32 disabled=no`;
  return html`<section class="panel"><div class="ph"><h2>${t("Prepare the router")}</h2><${Btn} cls="s" icon="copy" onClick=${() => copy(cmd)}>${t("Copy")}</${Btn}></div><div class="pb stack-s"><p class="dim">${t("Commands for the MikroTik terminal: a read-only account that works only from this server, and an encrypted API. Put your own password in place of the dots.")}</p><pre class="preline">${cmd}</pre><p class="dim small">${t("If the router blocks access in the input chain, allow TCP 8729 from {ip} there.", { ip: src })} ${t("For the REST connection add rest-api to the policy and use www-ssl instead of api-ssl.")}</p></div></section>`;
}
function RouterForm({ r, close, done }) {
  const [f, sf] = useState({ name: r.name || "", host: r.host || "", port: r.port || PORT[r.mode || "api-ssl"], mode: r.mode || "api-ssl", username: r.username || "aerie", password: "", fingerprint: r.fingerprint || "", enabled: r.id ? !!r.enabled : true, every: r.every ?? 5 });
  const [b, sb] = useState(false), [err, se] = useState(""), [cert, sc] = useState(null), [ok, so] = useState(null);
  const up = o => { sf(x => ({ ...x, ...o })); so(null); sc(null); se(""); }, conn = o => up({ ...o, fingerprint: "" });
  const same = r.id && f.host === r.host && +f.port === r.port && f.mode === r.mode && f.username === r.username;
  const test = async (g = f) => { sb(true); se(""); so(null); sc(null); try { so(await api("/routers/test", { ...g, id: r.id })); } catch (e) { if (e.body?.code === "untrusted") sc({ ...e.body.cert, changed: e.body.changed }); else se(t(e.message)); } sb(false); };
  const trust = () => { const g = { ...f, fingerprint: cert.fingerprint }; sf(g); test(g); };
  const save = async () => { sb(true); se(""); try { const x = await api("/routers" + (r.id ? "/" + r.id : ""), f); x.error ? fail(t(x.error)) : toast(t("Saved")); done(); } catch (e) { se(t(e.message)); sb(false); } };
  const ready = f.host && f.username && (f.password || same) && (f.mode === "api" || f.fingerprint);
  return html`<${Layer} title=${r.id ? t("Router settings") : t("Add a router")} width=${680} close=${close} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} disabled=${b || !f.host || !f.username || !(f.password || same)} onClick=${() => test()}>${b ? t("Connecting") : t("Test the connection")}</${Btn}><${Btn} kind="primary" disabled=${b || !ready || !!cert} onClick=${save}>${t("Save")}</${Btn}>`}>
    <div class="grid2"><${Field} label=${t("Address of the router")}><${In} mono v=${f.host} set=${x => conn({ host: x.trim() })} placeholder="192.168.88.1"/></${Field}><${Field} label=${t("Name")} hint=${t("Empty uses the address.")}><${In} v=${f.name} set=${x => up({ name: x })}/></${Field}>
      <${Field} label=${t("Connection")}><${Sel} v=${f.mode} set=${x => conn({ mode: x, port: PORT[x] })} opts=${MODES()}/></${Field}><${Field} label=${t("Port")}><${In} v=${f.port} set=${x => conn({ port: x })} inputmode="numeric"/></${Field}>
      <${Field} label=${t("User")}><${In} mono v=${f.username} set=${x => up({ username: x.trim() })}/></${Field}><${Field} label=${t("Password")} hint=${same ? t("Leave empty to keep the stored one.") : t("Stored encrypted and never shown again.")}><input class="in" type="password" autocomplete="new-password" value=${f.password} onInput=${e => up({ password: e.target.value })}/></${Field}>
      <${Field} label=${t("Read the data")}><${Sel} v=${f.every} set=${x => up({ every: +x })} opts=${[[1, t("every {n} min", { n: 1 })], [5, t("every {n} min", { n: 5 })], [15, t("every {n} min", { n: 15 })], [60, t("every {n} min", { n: 60 })], [0, t("only by hand")]]}/></${Field}></div>
    <${Check} v=${f.enabled} set=${x => up({ enabled: x })}>${t("Use this router")}</${Check}>
    ${f.mode === "api" && html`<${Note} kind="bad"><p>${t("Without encryption, anyone on the path can read the password. Use it only if the router cannot do TLS.")}</p></${Note}>`}
    ${cert && html`<${Note} kind=${cert.changed ? "bad" : ""} icon="lock"><p><b>${cert.changed ? t("The router now has a different certificate") : t("Is this your router?")}</b></p><dl class="kv small"><dt>${t("Subject")}</dt><dd>${cert.subject}</dd><dt>${t("Valid until")}</dt><dd>${cert.not_after && dt(cert.not_after)}</dd><dt>SHA-256</dt><dd class="mono">${fp(cert.fingerprint)}</dd></dl><p class="small dim">${cert.changed ? t("Continue only if you replaced it yourself. The password was not sent.") : t("The password was not sent yet. From now on only this certificate will be accepted. The router shows its fingerprint in System, Certificates.")}</p><div><${Btn} icon="check" onClick=${trust}>${t("Trust this certificate")}</${Btn}></div></${Note}>`}
    ${!cert && f.fingerprint && f.mode !== "api" && html`<p class="small dim row top"><${Ico} n="lock"/><span class="mono" style="overflow-wrap:anywhere">${fp(f.fingerprint)}</span></p>`}
    ${ok && html`<${Note} kind="good"><p><b>${t("Connected to {n}", { n: ok.identity })}</b> <span class="dim">${ok.version}</span></p><p class="small">${COUNTS(ok.counts)}</p>${ok.warnings.map(w => html`<p class="small dim">${w}</p>`)}<${Rights} l=${ok.rights}/></${Note}>`}
    ${err && html`<${Note} kind="bad"><p>${err}</p></${Note}>`}</${Layer}>`;
}
