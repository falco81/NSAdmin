// TSIG keys: creating, granting, trying and exporting keys for dynamic updates.
import { html, useState, useEffect, Ico, Btn, Field, In, Pick, Sel, Seg, Chips, Check, Layer, Empty, Note, Load, useApi, toast, fail, confirm, copy } from "./ui.js";
import { t } from "./i18n.js";
import { api, S } from "./state.js";
import { openReview } from "./review.js";
const ALGS = ["hmac-sha256", "hmac-sha384", "hmac-sha512"];
const low = s => (s || "").toLowerCase().replace(/\.$/, "");
const SCOPES = () => [["all", "globe", t("Whole zone"), t("Any record. For a DHCP server or another tool that manages everything.")],
  ["txt", "shield", t("Certificates"), t("Only TXT records, which Let's Encrypt and others use to verify the domain.")],
  ["names", "house", t("Chosen names"), t("Only the names you list, for example a home address that changes.")]];
export const scopeText = s => s.kind === "all" ? t("Whole zone") : s.kind === "txt" ? t("Certificates") + (s.names.length ? ": " + s.names.join(", ") : "") : s.kind === "names" ? s.names.join(", ") + (s.types.length ? " (" + s.types.join(", ") + ")" : "") : t("Own rules");
const scopeIcon = s => SCOPES().find(x => x[0] === s.kind)?.[1] || "settings";

const review = (request, done, title) => openReview({ url: "/keys", request, done, title });
const used = k => k.zones.length + k.other.length;

function KeyDialog({ data, zone, name, close, created, reload }) {
  const cur = name && zone && data.keys.find(k => k.name === name)?.zones.find(z => z.zone_id === zone.id);
  const free = data.keys.filter(k => k.writable && !/^rndc-key$/.test(k.name) && !(zone && k.zones.some(z => z.zone_id === zone.id)));
  const [mode, sm] = useState(name ? "old" : "new"), [nm, sn] = useState(name || (zone ? zone.name.replace(/\.(in-addr|ip6)\.arpa$/, "").replace(/[^A-Za-z0-9]+/g, "-") + "-update" : "")), [old, so] = useState(name || ""), [alg, sa] = useState("hmac-sha256"), [zid, sz] = useState(zone ? String(zone.id) : "");
  const [kind, sk] = useState(cur && cur.scope.kind !== "other" ? cur.scope.kind : zone?.addresses.length ? "all" : "txt"), [names, ss] = useState(cur?.scope.names || []), [types, sy] = useState(cur?.scope.types?.length ? cur.scope.types : ["A", "AAAA"]), [below, sb] = useState(!!cur?.scope.below), [busy, su] = useState(false);
  const z = data.zones.find(x => String(x.id) === zid), key = mode === "new" ? nm.trim() : old, dup = mode === "new" && data.keys.some(k => low(k.name) === low(nm.trim()));
  const bad = !key || dup || (mode === "new" && !/^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$/.test(nm.trim())) || (mode === "old" && !zid) || (zid && kind === "names" && !names.length);
  const go = async () => {
    su(true);
    try {
      const grants = zid ? [{ zone_id: +zid, scope: { kind, names: kind === "all" ? [] : names, types, below } }] : [];
      const req = mode === "new" ? { action: "create", name: nm.trim(), alg, secret: (await api("/tools/tsig", { alg })).secret, grants } : { action: "grant", name: old, view: data.keys.find(k => k.name === old)?.view || "", grants };
      close(); review(req, () => { reload(); if (mode === "new") created({ name: req.name, zone: z }); }, mode === "new" ? t("Create the key {n}", { n: req.name }) : t("Permissions of {n}", { n: old }));
    } catch (e) { fail(e); su(false); }
  };
  return html`<${Layer} cls="kd" title=${name ? t("What may {n} change?", { n: name }) : t("New permission for a key")} width=${720} close=${close} foot=${html`<span class="grow dim small">${t("You will see the exact change before it is made.")}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${bad || busy} onClick=${go}>${t("Continue")}</${Btn}>`}>
    ${!name && free.length ? html`<${Seg} v=${mode} set=${sm} label=${t("Key")} opts=${[["new", t("Generate a new key")], ["old", t("Use an existing key")]]}/>` : null}
    ${!name && (mode === "new" ? html`<div class="grid2"><${Field} label=${t("Name of the key")} error=${dup ? t("This name is already used.") : ""} hint=${t("The program sends it with every update.")}><${In} mono v=${nm} set=${sn} maxlength="120"/></${Field}><${Field} label=${t("Algorithm")} hint=${t("hmac-sha256 works everywhere.")}><${Sel} v=${alg} set=${sa} opts=${ALGS}/></${Field}></div>` : html`<${Field} label=${t("Key")}><${Pick} strict v=${old} set=${so} opts=${free.map(k => ({ v: k.name, l: k.name, d: k.alg }))}/></${Field}>`)}
    ${!zone && html`<${Field} label=${t("Zone")} hint=${mode === "new" ? t("Optional. More zones can be added later.") : ""}><${Pick} strict v=${zid} set=${v => sz(String(v))} opts=${[...(mode === "new" ? [{ v: "", l: t("None for now") }] : []), ...data.zones.filter(x => x.writable && !x.local).map(x => ({ v: String(x.id), l: x.name + (x.view ? ` (${x.view})` : "") }))]}/></${Field}>`}
    ${zid && html`<div class="stack-s"><h3>${t("What may it change?")}</h3><div class="kscopes" role="radiogroup">${SCOPES().map(([k, ic, l, d]) => html`<button type="button" role="radio" aria-checked=${String(kind === k)} class=${"kscope" + (kind === k ? " on" : "")} onClick=${() => sk(k)}><${Ico} n=${ic}/><b>${l}</b><span class="small dim">${d}</span></button>`)}</div></div>
      ${kind === "txt" ? html`<${Field} label=${t("Only for these names (optional)")} hint=${names.length ? t("The key may write only {l}.", { l: names.map(n => "_acme-challenge" + (n === "@" ? "" : "." + n)).join(", ") }) : t("Without names it may write any TXT record in the zone. @ means the domain itself and its wildcard.")}><${Chips} v=${names} set=${ss} suggest=${["@"]} label=${t("Names")} ph="www"/></${Field}>`
        : kind === "names" ? html`<div class="grid2"><${Field} label=${t("Names")} hint=${t("Short names, for example home.")}><${Chips} v=${names} set=${ss} label=${t("Names")} ph="www"/></${Field}><${Field} label=${t("Record types")}><${Chips} v=${types} set=${l => sy(l.map(x => x.toUpperCase()))} suggest=${["A", "AAAA", "TXT", "PTR", "CNAME", "SRV"]} label=${t("Record types")} ph="A"/></${Field}></div><${Check} v=${below} set=${sb}>${t("Also every name below them")}</${Check}>` : null}
      ${z && !z.dynamic && html`<${Note} icon="info"><p><b>${t("BIND will write the file of this zone by itself.")}</b> ${t("With the first update it sorts the records and drops comments and layout. The present text stays in the history. You can keep editing it here; by hand in the file only between rndc freeze and rndc thaw.")}</p></${Note}>`}` }</${Layer}>`;
}

const FORMATS = ({ name, alg, secret, srv, zone }) => { const Z = zone || "example.net", A = alg.toUpperCase(), q = `key "${name}" {\n\talgorithm ${alg};\n\tsecret "${secret}";\n};\n`; return [
  ["bind", "BIND, nsupdate", name + ".key", q, t("For nsupdate -k, dhcpd and other BIND servers.")],
  ["nsupdate", t("nsupdate example"), name + ".sh", `#!/bin/sh\n# Adds a record, the key is in the file ${name}.key\nnsupdate -k ${name}.key <<'END'\nserver ${srv}\nzone ${Z}\nupdate delete test.${Z}. A\nupdate add test.${Z}. 300 A 192.0.2.10\nsend\nEND\n`, t("Save the key in the BIND format next to it.")],
  ["certbot", "Certbot", "rfc2136.ini", `dns_rfc2136_server = ${srv}\ndns_rfc2136_port = 53\ndns_rfc2136_name = ${name}.\ndns_rfc2136_secret = ${secret}\ndns_rfc2136_algorithm = ${A}\n`, t("Certbot needs an IP address as the server. Use it with --dns-rfc2136-credentials.")],
  ["acme", "acme.sh", "nsupdate.env", `export NSUPDATE_SERVER="${srv}"\nexport NSUPDATE_KEY="/root/${name}.key"\nexport NSUPDATE_ZONE="${Z}."\n`, t("Save the key in the BIND format to the path in NSUPDATE_KEY, then use --dns dns_nsupdate.")],
  ["lego", "Traefik, lego", "rfc2136.env", `RFC2136_NAMESERVER=${srv}:53\nRFC2136_TSIG_ALGORITHM=${alg}.\nRFC2136_TSIG_KEY=${name}\nRFC2136_TSIG_SECRET=${secret}\n`, t("Environment of the container, with the DNS provider rfc2136.")],
  ["kea", "Kea DHCP", name + ".json", JSON.stringify({ "tsig-keys": [{ name, algorithm: A, secret }], "forward-ddns": { "ddns-domains": [{ name: Z + ".", "key-name": name, "dns-servers": [{ "ip-address": srv, port: 53 }] }] } }, null, 2) + "\n", t("Part of the DhcpDdns section in kea-dhcp-ddns.conf.")],
  ["dhcpd", "ISC DHCP", name + ".conf", q.replace(/"([^"]*)" \{/, "$1 {").replace(/secret "([^"]*)"/, "secret $1").replace(/\};\n$/, "}\n") + `\nzone ${Z}. {\n\tprimary ${srv};\n\tkey ${name};\n}\n`, t("Part of dhcpd.conf.")],
  ["text", t("Plain text"), name + ".txt", `${alg}:${name}:${secret}\n`, t("The form used by dig -y.")]]; };
const save = (name, text) => { const a = document.createElement("a"), u = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.href = u; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(u), 1000); };

export function ExportKey({ k, zone, fresh, close }) {
  const [d, sd] = useState(null), [err, se] = useState(""), [f, sf] = useState("bind"), [srv, sv] = useState(location.hostname), [show, sh] = useState(false);
  useEffect(() => { api("/keys/export", { name: k.name, view: k.view || "" }).then(sd, e => se(e.message)); }, []);
  const list = d ? FORMATS({ ...d, srv: srv || "192.0.2.1", zone: zone?.name }) : [], cur = list.find(x => x[0] === f);
  return html`<${Layer} cls="kx" title=${fresh ? t("The key {n} is ready", { n: k.name }) : t("Export {n}", { n: k.name })} width=${860} close=${close} foot=${html`<span class="grow dim small">${t("You can export it again at any time.")}</span><${Btn} onClick=${close}>${t("Close")}</${Btn}>${cur && html`<${Btn} icon="copy" onClick=${() => copy(cur[3])}>${t("Copy")}</${Btn}><${Btn} kind="primary" icon="download" onClick=${() => save(cur[2], cur[3])}>${t("Download {f}", { f: cur[2] })}</${Btn}>`}`}>
    ${err ? html`<${Note} kind="bad"><p>${err}</p></${Note}>` : !d ? html`<${Load}/>` : html`<div class="kcard"><${Ico} n="key-round"/><dl><dt>${t("Name of the key")}</dt><dd class="mono">${d.name}</dd><dt>${t("Algorithm")}</dt><dd class="mono">${d.alg}</dd><dt>${t("Secret")}</dt><dd class="mono ksec">${show ? d.secret : "•".repeat(24)}</dd></dl><div class="row"><${Btn} cls="s" onClick=${() => sh(!show)}>${show ? t("Hide") : t("Show")}</${Btn}><${Btn} cls="s sq" icon="copy" label=${t("Copy the secret")} onClick=${() => copy(d.secret)}/></div></div>
    <div class="kgrid"><div class="kfmt" role="tablist" aria-label=${t("Format")}>${list.map(x => html`<button type="button" role="tab" aria-selected=${String(f === x[0])} onClick=${() => sf(x[0])}>${x[1]}</button>`)}</div><div class="stack-s kout">${!["bind", "text"].includes(f) && html`<${Field} label=${t("Address of this server")}><${In} mono v=${srv} set=${sv}/></${Field}>`}<pre class="preline">${show ? cur[3] : cur[3].replaceAll(d.secret, "•".repeat(24))}</pre><p class="small dim">${cur[4]}</p></div></div>
    <${Note} icon="shield"><p>${t("Whoever has the key can change what it allows. Keep it only where it is used.")}</p></${Note}>`}</${Layer}>`;
}

const tryKey = async (k, z) => { try { const r = await api("/keys/try", { name: k.name, view: k.view || "", zone_id: z.zone_id }); r.ok ? toast(t("BIND accepts the key for {z}.", { z: z.zone })) : toast(({ PeerBadKey: t("BIND does not know this key yet."), PeerBadSignature: t("BIND has a different secret for this key."), PeerBadTime: t("The clock of the server is wrong."), REFUSED: t("BIND refuses updates with this key."), NOTAUTH: t("BIND does not answer for this zone.") })[r.code] || r.error || r.code, "bad"); } catch (e) { fail(e); } };
const replace = async (k, reload, created) => {
  if (!await confirm({ title: t("Generate a new secret for {n}?", { n: k.name }), text: t("The old secret stops working right after publishing. Every program that uses the key needs the new one."), yes: t("Generate"), danger: true })) return;
  try { const alg = ALGS.includes(k.alg) ? k.alg : ALGS[0]; review({ action: "replace", name: k.name, view: k.view, alg, secret: (await api("/tools/tsig", { alg })).secret }, () => { reload(); created({ name: k.name, view: k.view }); }, t("New secret for {n}", { n: k.name })); } catch (e) { fail(e); }
};

/** Panel in the settings of a zone. */
export function ZoneKeys({ z }) {
  const s = useApi(() => api("/keys"), [S.rev, z.id]), [dlg, sd] = useState(null), [ex, sx] = useState(null);
  if (s.error) return html`<${Note} kind="bad"><p>${s.error.message}</p></${Note}>`; if (!s.data) return html`<${Load}/>`;
  const zone = s.data.zones.find(x => x.id === z.id); if (!zone) return null;
  const l = s.data.keys.filter(k => k.zones.some(x => x.zone_id === z.id)), created = o => sx({ k: o, zone, fresh: true });
  return html`<section class="panel keys"><div class="ph"><span class="kico"><${Ico} n="key-round"/></span><div class="grow"><h2>${t("Keys for dynamic updates")}</h2><p class="small dim">${t("A program with a TSIG key changes records by itself: certificates, DHCP, a changing home address.")}</p></div>${zone.writable && !zone.local && html`<${Btn} kind=${l.length ? "" : "primary"} icon="plus" onClick=${() => sd({})}>${t("Add a key")}</${Btn}>`}</div>
    ${zone.local ? html`<${Note}><p>${t("The zone uses update-policy local. Only programs on this server may change it.")}</p></${Note}>` : null}
    ${l.map(k => { const u = k.zones.find(x => x.zone_id === z.id); return html`<div class="item krow" key=${k.name}><div class="grow"><div class="row wrap"><b class="mono">${k.name}</b><span class="tag">${k.alg}</span><span class=${"tag scope " + u.scope.kind} title=${u.scope.rules.join("\n")}><${Ico} n=${scopeIcon(u.scope)}/>${scopeText(u.scope)}</span></div>${used(k) > 1 && html`<p class="small faint">${t("Also used elsewhere: {l}", { l: [...k.zones.filter(x => x !== u).map(x => x.zone), ...k.other.map(x => (x.kind + " " + x.label).trim())].join(", ") })}</p>`}</div>
      <div class="row wrap kbt"><${Btn} cls="s" icon="download" onClick=${() => sx({ k, zone })}>${t("Export")}</${Btn}><${Btn} cls="s" onClick=${() => tryKey(k, u)}>${t("Try")}</${Btn}>${zone.writable && html`<${Btn} cls="s sq" kind="quiet" icon="pencil" label=${t("Change what {n} may do", { n: k.name })} onClick=${() => sd({ name: k.name })}/><${Btn} cls="s sq" kind="quiet" icon="trash-2" label=${t("Take {n} away from this zone", { n: k.name })} onClick=${() => review(used(k) > 1 ? { action: "revoke", name: k.name, view: k.view, zone_id: z.id } : { action: "delete", name: k.name, view: k.view }, s.reload, used(k) > 1 ? t("Take {n} away from this zone", { n: k.name }) : t("Remove the key {n}", { n: k.name }))}/>`}</div></div>`; })}
    ${!l.length && !zone.local && html`<div class="kempty"><p>${t("No key may change this zone now.")}</p></div>`}
    ${zone.addresses.length ? html`<${Note} kind="bad"><p><b>${t("Updates without a key are allowed from: {l}", { l: zone.addresses.join(", ") })}</b> ${t("An address is easy to fake. Give those programs a key and remove the addresses from allow-update below.")}</p></${Note}>` : null}
    ${dlg && html`<${KeyDialog} data=${s.data} zone=${zone} name=${dlg.name} created=${created} reload=${s.reload} close=${() => sd(null)}/>`}${ex && html`<${ExportKey} ...${ex} close=${() => sx(null)}/>`}</section>`;
}

/** All keys of the server. */
export function AllKeys() {
  const s = useApi(() => api("/keys"), [S.rev]), [dlg, sd] = useState(null), [ex, sx] = useState(null);
  if (s.error) return html`<${Note} kind="bad"><p>${s.error.message}</p></${Note}>`; if (!s.data) return html`<${Load}/>`;
  const created = o => sx({ k: o, zone: o.zone, fresh: true });
  return html`<section class="panel keys"><div class="ph"><span class="kico"><${Ico} n="key-round"/></span><div class="grow"><h2>${t("TSIG keys")}</h2><p class="small dim">${t("Passwords with which programs and other servers sign their requests to BIND.")}</p></div><${Btn} kind="primary" icon="plus" onClick=${() => sd({})}>${t("New key")}</${Btn}></div>
    ${s.data.keys.map(k => html`<div class="item krow" key=${k.view + k.name}><div class="grow stack-s"><div class="row wrap"><b class="mono">${k.name}</b><span class="tag">${k.alg}</span>${k.view && html`<span class="tag">${k.view}</span>`}${!used(k) && html`<span class="tag warn">${t("not used")}</span>`}</div>
      ${used(k) ? html`<div class="row wrap">${k.zones.map(z => html`<a class=${"tag scope " + z.scope.kind} href=${`/zones/${z.zone_id}?tab=settings`} title=${z.scope.rules.join("\n")}><${Ico} n=${scopeIcon(z.scope)}/><b>${z.zone}</b>${scopeText(z.scope)}</a>`)}${k.other.map(o => html`<span class="tag">${o.kind} ${o.label}</span>`)}</div>` : null}</div>
      <div class="row wrap kbt"><${Btn} cls="s" icon="download" onClick=${() => sx({ k, zone: k.zones[0] && { name: k.zones[0].zone } })}>${t("Export")}</${Btn}>${k.writable && html`<${Btn} cls="s" icon="plus" onClick=${() => sd({ name: k.name })}>${t("Zone")}</${Btn}><${Btn} cls="s sq" kind="quiet" icon="refresh-cw" label=${t("Generate a new secret for {n}", { n: k.name })} onClick=${() => replace(k, s.reload, created)}/><${Btn} cls="s sq" kind="quiet" icon="trash-2" disabled=${k.other.length > 0} label=${k.other.length ? t("The key is used by {l}", { l: k.other.map(o => (o.kind + " " + o.label).trim()).join(", ") }) : t("Remove the key {n}", { n: k.name })} onClick=${() => review({ action: "delete", name: k.name, view: k.view }, s.reload, t("Remove the key {n}", { n: k.name }))}/>`}</div></div>`)}
    ${!s.data.keys.length && html`<${Empty}>${t("There are no keys yet.")}</${Empty}>`}
    ${dlg && html`<${KeyDialog} data=${s.data} name=${dlg.name} created=${created} reload=${s.reload} close=${() => sd(null)}/>`}${ex && html`<${ExportKey} ...${ex} close=${() => sx(null)}/>`}</section>`;
}
