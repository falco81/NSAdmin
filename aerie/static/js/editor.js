// The record editor: type picker, generated form and the designers for complicated types.
import { html, useState, useEffect, useMemo, Ico, Btn, Type, Field, In, Pick, Area, Sel, Check, Seg, Tabs, Layer, Note, toast, fail, copy } from "./ui.js";
import { t, lang } from "./i18n.js";
import { prefill, S, api, set, stage, zoneOf, relName, openHost } from "./state.js";
import { useAddress, withDraft, ptrAdd, ptrTo } from "./host.js";
import { low, mapNow, waiting } from "./pending.js";
import { askDelete } from "./remove.js";
import { labelOf, whois, stable6, norm6 } from "./network.js";
import { RR, FAMILIES, rrInfo, parseRdata, buildRdata, validate, defaults, fixHost, quote, unquote, ip6 } from "./rr.js";

const L = d => lang() === "cs" ? d.cs : d.en;
const vmsg = m => { const [a, n] = m.split("|"); return t(a, { max: n }); };
export const openEditor = o => set({ editor: { ...o, k: Date.now() } });
const B = ({ busy, ...p }) => html`<${Btn} disabled=${busy} ...${p}/>`;
function useRun() {
  const [busy, sb] = useState(false), [err, se] = useState("");
  return { busy, err, run: async f => { sb(true); se(""); try { await f(); } catch (e) { se(e.message); } sb(false); } };
}
const Err = ({ e }) => e ? html`<p class="bad small" role="alert">${e}</p>` : null;

export function TypePicker({ v, onPick, all, only }) {
  const [q, sq] = useState(""), [old, so] = useState(false);
  const hit = k => !q || (k + " " + L(RR[k])).toLowerCase().includes(q.toLowerCase());
  return html`<div class="types"><${In} v=${q} set=${sq} placeholder=${t("Find a type, for example mail or certificate")} aria-label=${t("Find a type")}/>
    ${FAMILIES.filter(f => (old || q || f[0] !== "old")).map(([f, en, cs]) => { const l = Object.keys(RR).filter(k => RR[k].family === f && hit(k) && (only ? only.includes(k) : all || k !== "SOA")); return l.length ? html`<div class="g" key=${f}><span>${lang() === "cs" ? cs : en}</span><div class="l" style=${`--c:var(--f-${f})`}>${l.map(k => html`<button type="button" aria-pressed=${String(v === k)} title=${L(RR[k])} onClick=${() => onPick(k)}>${k}</button>`)}</div></div>` : null; })}
    <div class="row wrap">${!old && !q && !only ? html`<${Btn} kind="quiet" cls="s" onClick=${() => so(true)}>${t("Show historic types")}</${Btn}>` : null}
    ${/^type\d+$/i.test(q) && !only ? html`<${Btn} cls="s" onClick=${() => onPick(q.toUpperCase())}>${t("Use {x}", { x: q.toUpperCase() })}</${Btn}>` : null}</div></div>`;
}

// ------------------------------------------------------------------ designers. props: {type, v, put(values), name, setName, zone}
const STARTTLS = [[443, "", "HTTPS 443"], [25, "smtp", "SMTP 25"], [587, "smtp", "Submission 587"], [465, "", "SMTPS 465"], [143, "imap", "IMAP 143"], [993, "", "IMAPS 993"], [853, "", "DNS over TLS 853"], [389, "ldap", "LDAP 389"], [636, "", "LDAPS 636"], [5432, "postgres", "PostgreSQL 5432"], [21, "ftp", "FTP 21"], [110, "pop3", "POP3 110"]];
function CertSource({ onCerts, host, portChange }) {
  const [src, ss] = useState("host"), [h, sh] = useState(host || ""), [p, sp] = useState("443"), [st, sst] = useState(""), [pem, spem] = useState(""), r = useRun();
  useEffect(() => { if (host) sh(host); }, [host]);
  const pick = k => { const x = STARTTLS[+k]; if (x) { sp(String(x[0])); sst(x[1]); portChange?.(x[0]); } };
  return html`<${Seg} v=${src} set=${ss} label=${t("Certificate source")} opts=${[["host", t("From a server")], ["pem", t("Paste a certificate")]]}/>
    ${src === "host" ? html`<div class="grid2"><${Field} label=${t("Server")}><${In} mono v=${h} set=${sh} placeholder="mail.example.com"/></${Field}>
      <${Field} label=${t("Service")}><${Sel} v=${STARTTLS.findIndex(x => x[0] == p && x[1] === st)} set=${pick} opts=${[...STARTTLS.map((x, i) => [i, x[2]]), [-1, t("Other")]]}/></${Field}>
      <${Field} label=${t("Port")}><${In} v=${p} set=${x => { sp(x); portChange?.(x); }} inputmode="numeric"/></${Field}></div>
      <div><${B} icon="download" busy=${r.busy || !h} onClick=${() => r.run(async () => onCerts((await api("/tools/cert", { host: h, port: p, starttls: st })).certs))}>${t("Read the certificate")}</${B}></div>`
      : html`<${Field} label=${t("Certificate in PEM format")}><${Area} mono rows="5" v=${pem} set=${spem} placeholder="-----BEGIN CERTIFICATE-----"/></${Field}><div><${B} busy=${r.busy || !pem} onClick=${() => r.run(async () => onCerts((await api("/tools/pem", { pem })).certs))}>${t("Use this certificate")}</${B}></div>`}<${Err} e=${r.err}/>`;
}
const CertPick = ({ certs, i, si }) => html`<div class="stack-s">${certs.map((c, k) => html`<label class="check" key=${k}><input type="radio" checked=${k === i} onChange=${() => si(k)}/><span><b>${c.subject}</b> <span class="dim small">${c.ca && k ? t("authority") : t("server certificate")}, ${t("issued by {x}", { x: c.issuer })}, ${t("valid until {d}", { d: new Date(c.not_after).toLocaleDateString(lang()) })}</span></span></label>`)}</div>`;

function TlsaDesigner({ type, v, put, name, setName, zone }) {
  const sm = type === "SMIMEA"; const m0 = name.match(/^_(\d+)\._(tcp|udp|sctp)(?:\.(.*))?$/);
  const [certs, sc] = useState([]), [i, si] = useState(0), [port, sp] = useState(m0?.[1] || "443"), [proto, spr] = useState(m0?.[2] || "tcp"), [mail, sm2] = useState(""), r = useRun();
  const base = m0 ? m0[3] || "@" : name; const host = base === "@" || !base ? zone.name : base.endsWith(".") ? base.slice(0, -1) : base + "." + zone.name;
  const fill = (c, u = v) => { const d = c?.data[u.selector + "" + u.match]; if (d) put({ ...u, data: d }); };
  useEffect(() => { if (certs[i]) fill(certs[i]); }, [v.selector, v.match, certs, i]);
  const owner = (p = port, pr = proto) => setName(`_${p}._${pr}${base && base !== "@" ? "." + base : ""}`);
  return html`${sm ? html`<div class="row"><${Field} cls="grow" label=${t("E-mail address")} hint=${t("The record name is a hash of the part before @.")}><${In} v=${mail} set=${sm2} type="email"/></${Field}><${B} busy=${r.busy} onClick=${() => r.run(async () => setName((await api("/tools/smimea", { email: mail })).owner))}>${t("Fill in the name")}</${B}></div>`
    : html`<p class="dim small">${t("The record for {h}, port {p} belongs at {n}.", { h: host, p: port, n: `_${port}._${proto}.${host}` })} ${name !== `_${port}._${proto}${base && base !== "@" ? "." + base : ""}` ? html`<${Btn} cls="s" onClick=${() => owner()}>${t("Use this name")}</${Btn}>` : null}</p>`}
    <${CertSource} host=${sm ? "" : host} portChange=${p => { if (!sm) { sp(p); if (m0) owner(p); } }} onCerts=${c => { sc(c); si(0); if (!sm && !m0) owner(); put({ ...v, usage: "3", selector: "1", match: "1", data: c[0].data["11"] }); }}/>
    ${certs.length ? html`<${CertPick} certs=${certs} i=${i} si=${k => { si(k); put({ ...v, usage: certs[k].ca && k ? "2" : "3" }); }}/><p class="dim small">${t("3 1 1 is the usual choice: the record stays valid when the certificate is renewed with the same key.")}</p>` : null}<${Err} e=${r.err}/>`;
}
function CertDesigner({ put, v }) {
  const [certs, sc] = useState([]), [i, si] = useState(0); const use = (c, k) => put({ ...v, type: "PKIX", tag: "0", alg: "0", data: c[k].der });
  return html`<${CertSource} onCerts=${c => { sc(c); si(0); use(c, 0); }}/>${certs.length > 1 && html`<${CertPick} certs=${certs} i=${i} si=${k => { si(k); use(certs, k); }}/>`}`;
}
function SshfpDesigner({ put, name, zone, addMore }) {
  const [src, ss] = useState("host"), host = name === "@" ? zone.name : name.endsWith(".") ? name.slice(0, -1) : name + "." + zone.name;
  const [h, sh] = useState(host), [p, sp] = useState("22"), [txt, st] = useState(""), [keys, sk] = useState(null), [i, si] = useState(0), r = useRun();
  useEffect(() => sh(host), [host]);
  const use = (l, k) => { si(k); put({ alg: String(l[k].alg), fp: String(l[k].fp), data: l[k].hex }); };
  const got = x => { const l = x.keys.filter(k => k.fp === 2).concat(x.keys.filter(k => k.fp === 1)); sk(l); use(l, 0); };
  return html`<${Seg} v=${src} set=${ss} label=${t("Key source")} opts=${[["host", t("From a server")], ["txt", t("Paste keys")]]}/>
    ${src === "host" ? html`<div class="grid2"><${Field} label=${t("Server")}><${In} mono v=${h} set=${sh}/></${Field}><${Field} label=${t("Port")}><${In} v=${p} set=${sp} inputmode="numeric"/></${Field}></div><div><${B} icon="download" busy=${r.busy} onClick=${() => r.run(async () => got(await api("/tools/sshscan", { host: h, port: p })))}>${t("Read the SSH keys")}</${B}></div>`
      : html`<${Field} label=${t("Public keys")} hint="/etc/ssh/ssh_host_*_key.pub"><${Area} mono v=${txt} set=${st}/></${Field}><div><${B} busy=${r.busy || !txt} onClick=${() => r.run(async () => got(await api("/tools/sshkeys", { text: txt })))}>${t("Compute fingerprints")}</${B}></div>`}<${Err} e=${r.err}/>
    ${keys && html`<div class="stack-s">${keys.map((k, n) => html`<label class="check" key=${n}><input type="radio" checked=${n === i} onChange=${() => use(keys, n)}/><span class="mono small">${k.name} ${k.fp === 2 ? "SHA-256" : "SHA-1"} <span class="faint">${k.hex.slice(0, 24)}…</span></span></label>`)}
      ${addMore && html`<div><${Btn} cls="s" icon="plus" onClick=${() => { const l = keys.filter(k => k.fp === 2); addMore(l.map(k => `${k.alg} ${k.fp} ${k.hex}`)); }}>${t("Add all SHA-256 fingerprints")}</${Btn}></div>`}</div>`}`;
}
const CAS = [["letsencrypt.org", "Let's Encrypt"], ["pki.goog", "Google Trust Services"], ["digicert.com", "DigiCert"], ["sectigo.com", "Sectigo"], ["globalsign.com", "GlobalSign"], ["amazon.com", "Amazon"], ["ssl.com", "SSL.com"], ["buypass.com", "Buypass"], ["actalis.it", "Actalis"], ["certum.pl", "Certum"], ["postsignum.cz", "PostSignum"], ["ica.cz", "I.CA"], ["harica.gr", "HARICA"]];
function CaaDesigner({ v, put, addMore }) {
  const p = (v.value || "").split(";").map(s => s.trim()), ca = p[0], par = Object.fromEntries(p.slice(1).filter(Boolean).map(s => s.split("=").map(x => x.trim())));
  const mk = (c, o) => put({ ...v, value: c + Object.entries(o).filter(([, x]) => x).map(([k, x]) => `; ${k}=${x}`).join("") || ";" });
  if (v.tag === "iodef") return html`<${Field} label=${t("Send violation reports to")} hint=${t("An e-mail address with mailto: or a web address.")}><${In} v=${v.value} set=${x => put({ ...v, value: x && x.includes("@") && !x.startsWith("mailto:") ? "mailto:" + x : x })} placeholder="mailto:security@example.com"/></${Field}>`;
  if (!["issue", "issuewild"].includes(v.tag)) return html`<p class="dim small">${t("Enter the value below.")}</p>`;
  return html`<div class="field"><span class="lab">${t("Who may issue certificates")}</span><div class="row wrap">${CAS.map(([d, n]) => html`<button type="button" class="btn s" aria-pressed=${String(ca === d)} style=${ca === d ? "background:var(--accent);color:var(--on-accent)" : ""} onClick=${() => mk(d, par)}>${n}</button>`)}<button type="button" class="btn s danger" onClick=${() => mk("", {})}>${t("Nobody")}</button></div></div>
    <div class="grid2"><${Field} label=${t("Authority domain")}><${In} mono v=${ca} set=${x => mk(x, par)}/></${Field}><${Field} label=${t("Only this account")} hint="accounturi"><${In} mono v=${par.accounturi} set=${x => mk(ca, { ...par, accounturi: x })} placeholder="https://acme-v02.api.letsencrypt.org/acme/acct/…"/></${Field}
    ><${Field} label=${t("Only this validation")} hint="validationmethods"><${Sel} v=${par.validationmethods || ""} set=${x => mk(ca, { ...par, validationmethods: x })} opts=${[["", t("Any")], ["dns-01", "dns-01"], ["http-01", "http-01"], ["tls-alpn-01", "tls-alpn-01"], ["dns-account-01", "dns-account-01"]]}/></${Field}></div>
    ${v.tag === "issue" && addMore && ca ? html`<div><${Btn} cls="s" icon="plus" onClick=${() => addMore([`0 issuewild ";"`])}>${t("Also forbid wildcard certificates")}</${Btn}></div>` : null}`;
}
const TXTKINDS = () => [["", t("Plain text")], ["spf", "SPF"], ["dkim", "DKIM"], ["dmarc", "DMARC"], ["acme", t("ACME challenge")], ["mtasts", "MTA-STS"], ["tlsrpt", "TLS-RPT"], ["bimi", "BIMI"], ["dkimpol", t("No DKIM keys")], ["verify", t("Site verification")]];
const txtKind = (s, n) => /^v=spf1/i.test(s) ? "spf" : /^v=DMARC1/i.test(s) ? "dmarc" : /_domainkey/.test(n) ? "dkim" : /^_acme-challenge/.test(n) ? "acme" : /^v=STSv1/i.test(s) ? "mtasts" : /^v=TLSRPTv1/i.test(s) ? "tlsrpt" : /^v=BIMI1/i.test(s) ? "bimi" : "";
const tagsOf = s => Object.fromEntries(s.split(";").map(x => x.trim()).filter(Boolean).map(x => { const i = x.indexOf("="); return [x.slice(0, i).trim(), x.slice(i + 1).trim()]; }));
const tagStr = o => Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}=${v}`).join("; ");
function TxtDesigner({ v, put, name, setName }) {
  const [k, sk] = useState(() => txtKind(v.text, name)); const w = s => put({ text: s });
  const start = x => { sk(x); const pre = { spf: ["", "v=spf1 mx -all"], dmarc: ["_dmarc", "v=DMARC1; p=none"], dkim: ["mail._domainkey", v.text], acme: ["_acme-challenge", ""], mtasts: ["_mta-sts", `v=STSv1; id=${new Date().toISOString().replace(/\D/g, "").slice(0, 14)}`], tlsrpt: ["_smtp._tls", "v=TLSRPTv1; rua=mailto:"], bimi: ["default._bimi", "v=BIMI1; l=https://"], dkimpol: ["*._domainkey", "v=DKIM1; p="], verify: ["@", "google-site-verification="] }[x]; if (pre) { if (pre[0]) setName(pre[0]); else if (!name) setName("@"); if (txtKind(v.text, name) !== x || !v.text) w(pre[1]); } };
  return html`<div class="row wrap">${TXTKINDS().map(([a, b]) => html`<button type="button" class="btn s" aria-pressed=${String(k === a)} style=${k === a ? "background:var(--accent);color:var(--on-accent)" : ""} onClick=${() => start(a)}>${b}</button>`)}</div>
    ${k === "spf" ? html`<${Spf} s=${v.text} w=${w}/>` : k === "dmarc" ? html`<${Dmarc} s=${v.text} w=${w}/>` : k === "dkim" ? html`<${Dkim} w=${w} name=${name} setName=${setName}/>` : k === "acme" ? html`<p class="dim small">${t("Paste the token from your ACME client. Its name is usually _acme-challenge followed by the host.")}</p>`
      : k === "tlsrpt" ? html`<${Field} label=${t("Send reports to")}><${In} v=${(tagsOf(v.text).rua || "").replace("mailto:", "")} set=${x => w("v=TLSRPTv1; rua=mailto:" + x)}/></${Field}>`
        : k === "bimi" ? html`<div class="grid2"><${Field} label=${t("Logo address (SVG)")}><${In} v=${tagsOf(v.text).l} set=${x => w(tagStr({ v: "BIMI1", l: x, a: tagsOf(v.text).a }))}/></${Field}><${Field} label=${t("Certificate address")}><${In} v=${tagsOf(v.text).a} set=${x => w(tagStr({ v: "BIMI1", l: tagsOf(v.text).l, a: x }))}/></${Field}></div>`
          : k === "mtasts" ? html`<p class="dim small">${t("Change the id every time you change the policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt.")}</p>` : k === "dkimpol" ? html`<p class="dim small">${t("Tells receivers that this domain does not sign mail.")}</p>` : null}`;
}
/** Text box that reports its value when it is left, so typing a list is not rewritten midway. */
function Lazy({ label, value, commit, ...p }) {
  const [x, sx] = useState(value); useEffect(() => sx(value), [value]);
  return html`<${Field} label=${label}><${In} mono v=${x} set=${sx} onBlur=${() => x !== value && commit(x)} ...${p}/></${Field}>`;
}
function Spf({ s, w }) {
  const p = s.split(/\s+/).filter(Boolean).slice(1), all = p.find(x => /^[-~?+]?all$/.test(x)) || "-all", red = p.find(x => x.startsWith("redirect=")) || "", rest = p.filter(x => x !== all && x !== red);
  const mk = (r, a = all) => w(["v=spf1", ...r, red, red ? "" : a].filter(Boolean).join(" ")); const has = x => rest.includes(x), tog = x => mk(has(x) ? rest.filter(y => y !== x) : [x, ...rest]);
  const list = pre => rest.filter(x => x.startsWith(pre)).map(x => x.slice(pre.length)).join(" "), setl = (pre, val) => mk([...rest.filter(x => !x.startsWith(pre)), ...val.split(/[\s,]+/).filter(Boolean).map(x => pre + x)]);
  const n = p.filter(x => /^[-~?+]?(include:|a\b|mx\b|exists:|ptr\b|redirect=)/.test(x)).length;
  return html`<div class="row wrap" style="gap:1.4rem"><${Check} v=${has("mx")} set=${() => tog("mx")}>${t("Servers from MX records")}</${Check}><${Check} v=${has("a")} set=${() => tog("a")}>${t("The host itself (A, AAAA)")}</${Check}></div>
    <div class="grid2"><${Lazy} label=${t("IPv4 addresses")} value=${list("ip4:")} commit=${x => setl("ip4:", x)} placeholder="192.0.2.0/24"/><${Lazy} label=${t("IPv6 addresses")} value=${list("ip6:")} commit=${x => setl("ip6:", x)} placeholder="2001:db8::/32"/><${Lazy} label=${t("Other senders (include)")} value=${list("include:")} commit=${x => setl("include:", x)} placeholder="_spf.google.com"/>
    <${Field} label=${t("Everyone else")}><${Sel} v=${all} set=${a => mk(rest, a)} opts=${[["-all", t("-all reject")], ["~all", t("~all mark as suspicious")], ["?all", t("?all no opinion")]]}/></${Field}></div>
    <p class=${"small " + (n > 10 ? "bad" : "dim")}>${t("{n} of at most 10 DNS lookups used.", { n })}</p>`;
}
function Dmarc({ s, w }) {
  const o = tagsOf(s), up = (k, v) => w(tagStr({ v: "DMARC1", p: "none", ...o, [k]: v })); const m = x => x.split(/[\s,]+/).filter(Boolean).map(y => /^(mailto|https?):/.test(y) ? y : "mailto:" + y).join(",");
  const pol = [["none", t("none, only watch")], ["quarantine", t("quarantine, to spam")], ["reject", t("reject, refuse")]];
  return html`<div class="grid2"><${Field} label=${t("Policy")}><${Sel} v=${o.p} set=${x => up("p", x)} opts=${pol}/></${Field}><${Field} label=${t("Policy for subdomains")}><${Sel} v=${o.sp || ""} set=${x => up("sp", x)} opts=${[["", t("same")], ...pol]}/></${Field}>
    <${Lazy} label=${t("Daily reports to")} value=${(o.rua || "").replace(/mailto:/g, "")} commit=${x => up("rua", m(x))}/><${Lazy} label=${t("Failure reports to")} value=${(o.ruf || "").replace(/mailto:/g, "")} commit=${x => up("ruf", m(x))}/>
    <${Field} label=${t("DKIM alignment")}><${Sel} v=${o.adkim || ""} set=${x => up("adkim", x)} opts=${[["", t("relaxed")], ["s", t("strict")]]}/></${Field}><${Field} label=${t("SPF alignment")}><${Sel} v=${o.aspf || ""} set=${x => up("aspf", x)} opts=${[["", t("relaxed")], ["s", t("strict")]]}/></${Field}></div>`;
}
function Dkim({ w, name, setName }) {
  const [kind, sk] = useState("2048"), [priv, sp] = useState(""), [sel, ss] = useState(() => name.split("._domainkey")[0] || "mail"), tail = name.split("._domainkey")[1] || "", r = useRun();
  return html`<div class="grid2"><${Field} label=${t("Selector")}><${In} mono v=${sel} set=${x => { ss(x); setName(x + "._domainkey" + tail); }}/></${Field}><${Field} label=${t("Key")}><${Sel} v=${kind} set=${sk} opts=${[["2048", "RSA 2048"], ["4096", "RSA 4096"], ["ed25519", "Ed25519"]]}/></${Field}></div>
    <div><${B} icon="key-round" busy=${r.busy} onClick=${() => r.run(async () => { const d = await api("/tools/dkim", { kind }); sp(d.private); w(`v=DKIM1; k=${d.k}; p=${d.p}`); })}>${t("Generate a key pair")}</${B}></div><${Err} e=${r.err}/>
    ${priv && html`<${Note}><p>${t("Save the private key to your mail server now. It is not stored here and cannot be shown again.")}</p><pre class="preline" style="max-height:9rem;overflow:auto">${priv}</pre><div><${Btn} cls="s" icon="copy" onClick=${() => copy(priv)}>${t("Copy private key")}</${Btn}></div></${Note}>`}`;
}
function DsDesigner({ type, put, name, zone }) {
  const [k, sk] = useState(""), [l, sl] = useState(null), r = useRun(), n = name === "@" ? zone.name + "." : name.endsWith(".") ? name : name + "." + zone.name + ".";
  return html`<${Field} label=${t("DNSKEY of {n}", { n })} hint=${t("Paste the DNSKEY records of the signed subzone.")}><${Area} mono v=${k} set=${sk} placeholder="257 3 13 mdsswUyr3DPW…"/></${Field}>
    <div class="row wrap"><${B} busy=${r.busy || !k} onClick=${() => r.run(async () => { const d = await api("/tools/ds", { name: n, dnskey: k }); const x = d.ds.sort((a, b) => b.ksk - a.ksk || a.digest_type - b.digest_type); sl(x); put({ tag: String(x[0].tag), alg: String(x[0].alg), dt: String(x[0].digest_type), digest: x[0].digest }); })}>${t("Compute {x}", { x: type })}</${B}>
    <${B} busy=${r.busy} onClick=${() => r.run(async () => { const a = await api("/lookup", { name: n, type: "DNSKEY" }); const x = a.answer.filter(y => y.type === "DNSKEY").map(y => y.data).join("\n"); if (!x) throw new Error(t("{n} has no DNSKEY.", { n })); sk(x); })}>${t("Look up the DNSKEY")}</${B}></div><${Err} e=${r.err}/>
    ${l && html`<div class="stack-s">${l.map(d => html`<button type="button" class="btn s" style="justify-content:start" onClick=${() => put({ tag: String(d.tag), alg: String(d.alg), dt: String(d.digest_type), digest: d.digest })}><span class="mono cut">${d.tag} ${d.alg} ${d.digest_type} ${d.digest.slice(0, 26)}…</span></button>`)}</div>`}`;
}
function PgpDesigner({ put, setName }) {
  const [e, se] = useState(""), [k, sk] = useState(""), r = useRun();
  return html`<${Field} label=${t("E-mail address")} hint=${t("The record name is a hash of the part before @.")}><${In} v=${e} set=${se} type="email"/></${Field}><${Field} label=${t("Public key")}><${Area} mono v=${k} set=${sk} placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"/></${Field}>
    <div><${B} busy=${r.busy || !e || !k} onClick=${() => r.run(async () => { const d = await api("/tools/openpgp", { email: e, key: k }); setName(d.owner); put({ key: d.data }); })}>${t("Fill in the record")}</${B}></div><${Err} e=${r.err}/>`;
}
function DhcidDesigner({ put, name, zone }) {
  const [k, sk] = useState("duid"), [i, si] = useState(""), r = useRun();
  return html`<div class="grid2"><${Field} label=${t("Identifier type")}><${Sel} v=${k} set=${sk} opts=${[["duid", "DUID"], ["client-id", "Client ID"], ["mac", "MAC"]]}/></${Field}><${Field} label=${t("Identifier (hexadecimal)")}><${In} mono v=${i} set=${si}/></${Field}></div><div><${B} busy=${r.busy || !i} onClick=${() => r.run(async () => put({ data: (await api("/tools/dhcid", { fqdn: (name === "@" ? "" : name + ".") + zone.name + ".", kind: k, ident: i })).data }))}>${t("Compute")}</${B}></div><${Err} e=${r.err}/>`;
}
const SRV = [["_sip._udp", 5060, "SIP"], ["_sip._tcp", 5060, "SIP TCP"], ["_sips._tcp", 5061, "SIP TLS"], ["_xmpp-client._tcp", 5222, "XMPP"], ["_xmpp-server._tcp", 5269, "XMPP server"], ["_imaps._tcp", 993, "IMAPS"], ["_submission._tcp", 587, "Submission"], ["_submissions._tcp", 465, "Submissions"], ["_autodiscover._tcp", 443, "Autodiscover"], ["_caldavs._tcp", 443, "CalDAV"], ["_carddavs._tcp", 443, "CardDAV"], ["_ldap._tcp", 389, "LDAP"], ["_kerberos._udp", 88, "Kerberos"], ["_kpasswd._udp", 464, "Kpasswd"], ["_ntp._udp", 123, "NTP"], ["_minecraft._tcp", 25565, "Minecraft"], ["_matrix-fed._tcp", 8448, "Matrix"], ["_stun._udp", 3478, "STUN"], ["_turn._udp", 3478, "TURN"], ["_vlmcs._tcp", 1688, "KMS"], ["_mqtt._tcp", 1883, "MQTT"], ["_ipp._tcp", 631, "IPP"]];
const SrvDesigner = ({ v, put, name, setName }) => { const tail = name.replace(/^(_[^.]+\._[^.]+)\.?/, ""); return html`<div class="field"><span class="lab">${t("Common services")}</span><div class="row wrap">${SRV.map(([n, p, l]) => html`<button type="button" class="btn s" onClick=${() => { setName(n + (tail && tail !== "@" ? "." + tail : "")); put({ ...v, port: String(p) }); }}>${l}</button>`)}</div></div>`; };
const NAPTR = [["SIP UDP", { flags: "S", service: "SIP+D2U", repl: "_sip._udp" }], ["SIP TCP", { flags: "S", service: "SIP+D2T", repl: "_sip._tcp" }], ["SIP TLS", { flags: "S", service: "SIPS+D2T", repl: "_sips._tcp" }], ["ENUM SIP", { flags: "U", service: "E2U+sip", regexp: "!^.*$!sip:info@example.com!", repl: "." }], ["ENUM tel", { flags: "U", service: "E2U+tel", regexp: "!^.*$!tel:+420123456789!", repl: "." }]];
const NaptrDesigner = ({ v, put }) => html`<div class="field"><span class="lab">${t("Start from an example")}</span><div class="row wrap">${NAPTR.map(([l, o]) => html`<button type="button" class="btn s" onClick=${() => put({ ...v, regexp: "", ...o })}>${l}</button>`)}</div></div>`;

const svcParse = s => { const o = {}; for (const m of (s || "").matchAll(/([a-z0-9-]+)(?:=("(?:[^"\\]|\\.)*"|\S+))?/gi)) o[m[1].toLowerCase()] = m[2] ? unquote(m[2]) : true; return o; };
const svcStr = o => ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp", ...Object.keys(o).filter(k => /^key\d+$/.test(k))].filter(k => o[k] !== undefined && o[k] !== "" && o[k] !== false).map(k => o[k] === true ? k : /^[\w.,:/+=-]+$/.test(o[k]) ? `${k}=${o[k]}` : `${k}="${o[k].replace(/(["\\])/g, "\\$1")}"`).join(" ");
function SvcParams({ v, set: put, zone, name }) {
  const o = svcParse(v), up = (k, x) => put(svcStr({ ...o, [k]: x })), al = (o.alpn || "").split(",").filter(Boolean), r = useRun();
  return html`<div class="field"><span class="lab">${t("Protocols (alpn)")}</span><div class="row wrap" style="gap:1.1rem">${[["h3", "HTTP/3"], ["h2", "HTTP/2"], ["http/1.1", "HTTP/1.1"], ["dot", "DoT"], ["doq", "DoQ"]].map(([k, l]) => html`<${Check} v=${al.includes(k)} set=${x => up("alpn", (x ? [...al, k] : al.filter(y => y !== k)).join(","))}>${l}</${Check}>`)}</div></div>
    <div class="grid2"><${Field} label=${t("Port")} hint=${t("Empty means the default port.")}><${In} v=${o.port} set=${x => up("port", x)} inputmode="numeric"/></${Field}><${Field} label="IPv4 hint"><${In} mono v=${o.ipv4hint} set=${x => up("ipv4hint", x.replace(/\s/g, ""))}/></${Field}><${Field} label="IPv6 hint"><${In} mono v=${o.ipv6hint} set=${x => up("ipv6hint", x.replace(/\s/g, ""))}/></${Field}><${Field} label="ECH"><${In} mono v=${o.ech} set=${x => up("ech", x.trim())}/></${Field}><${Field} label="DoH path"><${In} mono v=${o.dohpath} set=${x => up("dohpath", x)} placeholder="/dns-query{?dns}"/></${Field}><${Field} label=${t("Mandatory keys")}><${In} mono v=${o.mandatory} set=${x => up("mandatory", x.replace(/\s/g, ""))} placeholder="alpn,port"/></${Field}></div>
    <div class="row wrap"><${Check} v=${o["no-default-alpn"]} set=${x => up("no-default-alpn", x)}>no-default-alpn</${Check}><${Btn} cls="s" onClick=${() => r.run(async () => { const n = name === "@" ? zone.name : name.endsWith(".") ? name : name + "." + zone.name; const [a, b] = await Promise.all(["A", "AAAA"].map(x => api("/lookup", { name: n, type: x }))); const g = (l, y) => l.answer.filter(z => z.type === y).map(z => z.data).join(","); put(svcStr({ ...o, ipv4hint: g(a, "A"), ipv6hint: g(b, "AAAA") })); })}>${t("Fill hints from DNS")}</${Btn}></div><${Err} e=${r.err}/>`;
}
const dms = (d, p, n) => { const a = Math.abs(d), g = Math.floor(a), m = Math.floor((a - g) * 60), s = ((a - g) * 60 - m) * 60; return `${g} ${m} ${s.toFixed(3)} ${d >= 0 ? p : n}`; };
function locParse(s) { const k = s.split(/\s+/), n = [], out = []; let i = 0; for (const [p, m] of [["N", "S"], ["E", "W"]]) { let a = []; while (i < k.length && k[i] !== p && k[i] !== m) a.push(+k[i++]); if (i >= k.length) return null; const v = a[0] + (a[1] || 0) / 60 + (a[2] || 0) / 3600; out.push(k[i++] === p ? v : -v); } const r = k.slice(i).map(x => x.replace(/m$/, "")); return { lat: +out[0].toFixed(6), lon: +out[1].toFixed(6), alt: r[0] || "0", size: r[1] || "1", hp: r[2] || "10000", vp: r[3] || "10" }; }
function LocField({ v, set: put }) {
  const [o, so] = useState(() => (v && locParse(v)) || { lat: "", lon: "", alt: "0", size: "1", hp: "10", vp: "10" });
  const up = x => { const n = { ...o, ...x }; so(n); const a = parseFloat(n.lat), b = parseFloat(n.lon); put(Math.abs(a) <= 90 && Math.abs(b) <= 180 ? `${dms(a, "N", "S")} ${dms(b, "E", "W")} ${n.alt || 0}m ${n.size || 1}m ${n.hp || 10}m ${n.vp || 10}m` : ""); };
  return html`<div class="grid2">${[["lat", t("Latitude"), "49.5938"], ["lon", t("Longitude"), "17.2509"], ["alt", t("Altitude (m)"), "219"], ["size", t("Size (m)"), "1"], ["hp", t("Horizontal precision (m)"), "10"], ["vp", t("Vertical precision (m)"), "10"]].map(([k, l, ph]) => html`<${Field} label=${l}><${In} v=${o[k]} placeholder=${ph} inputmode="decimal" set=${x => { const m = k === "lat" && x.match(/^\s*(-?[\d.]+)[,;\s]+(-?[\d.]+)\s*$/); up(m ? { lat: m[1], lon: m[2] } : { [k]: x.replace(",", ".") }); }}/></${Field}>`)}</div>
    <div class="row wrap"><${Btn} cls="s" icon="map-pin" onClick=${() => navigator.geolocation?.getCurrentPosition(p => up({ lat: p.coords.latitude.toFixed(6), lon: p.coords.longitude.toFixed(6), ...(p.coords.altitude ? { alt: p.coords.altitude.toFixed(0) } : {}) }), () => fail(t("The browser did not provide a position")))}>${t("Use my position")}</${Btn}><span class="dim small">${t("You can paste both coordinates from a map into Latitude.")}</span></div>`;
}
function AplField({ v, set: put }) {
  const [x, sx] = useState(() => (v || "").split(" ").filter(Boolean).map(s => s.replace(/^(!?)[12]:/, "$1")).join("\n"));
  return html`<${Area} mono v=${x} set=${s => { sx(s); put(s.split(/\s+/).filter(Boolean).map(a => { const n = a[0] === "!", b = a.replace(/^!/, ""); return (n ? "!" : "") + (b.includes(":") ? "2:" : "1:") + (b.includes("/") ? b : b + (b.includes(":") ? "/128" : "/32")); }).join(" ")); }} placeholder=${"192.168.0.0/16\n!192.168.5.0/24"}/>`;
}
function FreeIp({ v, put }) {
  const [m, sm] = useState(null), n = m && mapNow(m).nets.filter(x => Object.keys(x.hosts).length); useEffect(() => { api("/ipmap").then(sm, () => sm({ nets: [] })); }, []);
  const [net, ss] = useState(""); if (!n?.length) return null; const cur = n.find(x => x.net === net) || n[0], free = []; const dh = cur.dhcp, busy = i => dh && (dh.leases[i] || dh.arp[i] || dh.pools.some(([a, b]) => i >= a && i <= b)); for (let i = 2; i < 255 && free.length < 8; i++) if (!cur.hosts[i] && !busy(i)) free.push(i);
  return html`<div class="grid2"><${Field} label=${t("Network")}><${Sel} v=${cur.net} set=${ss} opts=${n.map(x => [x.net, x.net + ".0/24"])}/></${Field}><div class="field"><span class="lab">${t("Free addresses")}</span><div class="row wrap">${free.map(i => html`<button type="button" class="btn s" onClick=${() => put({ ip: cur.net + "." + i })}>.${i}</button>`)}</div>${dh ? html`<div class="hint">${t("Without DHCP ranges, leases and addresses seen on the network.")}</div>` : null}</div></div>`;
}
const DESIGN = { A: FreeIp, TLSA: TlsaDesigner, SMIMEA: TlsaDesigner, CERT: CertDesigner, SSHFP: SshfpDesigner, CAA: CaaDesigner, TXT: TxtDesigner, SPF: TxtDesigner, DS: DsDesigner, CDS: DsDesigner, OPENPGPKEY: PgpDesigner, DHCID: DhcidDesigner, SRV: SrvDesigner, NAPTR: NaptrDesigner };

/** The same for a public domain: only its own public names are offered, never the local ones. */
function PublicHost({ v, set: put, full, zone, ...p }) {
  const q = low(full), l = new Map(); zone.items.filter(i => /^(A|AAAA|CNAME)$/.test(i.rtype)).forEach(i => l.set(low(i.fqdn), { v: i.fqdn, l: low(i.fqdn), s: `${i.rtype} ${i.rdata}` }));
  waiting().filter(w => w.zone_id === zone.id && /^(A|AAAA|CNAME)$/.test(w.rtype)).forEach(w => w.gone ? l.delete(low(w.fqdn)) : l.set(low(w.fqdn), { v: w.fqdn + ".", l: low(w.fqdn), s: `${w.rtype} ${w.rdata}` }));
  const inside = q === zone.name || q.endsWith("." + zone.name), there = l.has(q) || l.has("*." + q.split(".").slice(1).join("."));
  return html`<div class="stack-s"><${Pick} mono v=${v} set=${put} opts=${[...l.values()]} ...${p}/>${q && inside && !there ? html`<p class="small warn">${t("{x} does not exist in this public domain.", { x: q })}</p>` : null}</div>`;
}
/** A name a record points to: offers names from the zones managed here and says when the typed one does not exist. */
function HostField({ v, set: put, full, zone, ...p }) {
  if (zone.cloud) return html`<${PublicHost} v=${v} set=${put} full=${full} zone=${zone} ...${p}/>`;
  const [d, sd] = useState({ names: [], exact: null }), q = full.replace(/\.$/, "").toLowerCase(), raw = (v || "").trim().replace(/\.$/, "");
  useEffect(() => { let live = true; const h = setTimeout(() => api("/names?q=" + encodeURIComponent(raw === "@" ? "" : raw)).then(r => live && sd(o => ({ ...o, names: r.names })), () => { }), 180); return () => { live = false; clearTimeout(h); }; }, [raw]);
  useEffect(() => { let live = true; sd(o => ({ ...o, exact: null })); if (!raw || !q) return; const h = setTimeout(() => api("/names?q=" + encodeURIComponent(q)).then(r => live && sd(o => ({ ...o, exact: r.exact })), () => { }), 350); return () => { live = false; clearTimeout(h); }; }, [q]);
  // names that exist only in the draft are offered too, and those it deletes say so
  const names = waiting().filter(p => !p.cloud && /^(A|AAAA|CNAME)$/.test(p.rtype)), leaves = n => names.some(p => p.gone && low(p.fqdn) === low(n)) && !names.some(p => !p.gone && low(p.fqdn) === low(n));
  const fresh = have => [...new Map(names.filter(p => !p.gone && low(p.fqdn).includes(raw.toLowerCase()) && !have.some(h => low(h.name) === low(p.fqdn))).map(p => [low(p.fqdn), { name: p.fqdn + ".", types: p.rtype, ip: p.ip, wait: p.wait }])).values()];
  const drafted = () => Object.entries(S.draft).some(([z, l]) => { const zn = S.zones.find(x => x.id === +z)?.name; return zn && l.some(o => o.op !== "delete" && o.name && (o.name === "@" ? zn : o.name.endsWith(".") ? o.name.slice(0, -1) : `${o.name}.${zn}`).toLowerCase() === q); });
  return html`<div class="stack-s"><${Pick} mono v=${v} set=${put} opts=${[...fresh(d.names), ...d.names].map(n => ({ v: n.name, l: n.name.slice(0, -1), s: [n.types, n.ip, leaves(n.name) ? t("will be deleted") : n.wait && t("will be added")].filter(Boolean).join(" ") }))} ...${p}/>${d.exact === false && !drafted() ? html`<p class="small warn">${t("{x} does not exist in your zones yet.", { x: q })}</p>` : null}</div>`;
}
/** An address: offers devices known from the network. */
const IpField = ({ six, ...p }) => { const l = (S.dhcp?.devices || []).flatMap(d => d.ips.filter(a => a.ip.includes(":") === six && a.kind !== "random" && !/^fe80:/i.test(a.ip)).map(a => ({ v: a.ip, s: [labelOf(d) || d.host || d.name, d.mac].filter(Boolean).join(", ") }))); return html`<${Pick} mono opts=${l} ...${p}/>`; };

function FieldFor({ d, v, set: put, err, zone, name }) {
  const label = L(d), x = v ?? "";
  if (d.kind === "svc") return html`<${SvcParams} v=${x} set=${put} zone=${zone} name=${name}/>`;
  if (d.kind === "loc") return html`<${LocField} v=${x} set=${put}/>`;
  if (d.kind === "enum") return html`<${Field} label=${label} error=${err}><${Sel} v=${x} set=${put} opts=${d.opts.some(o => String(o[0]) === x) || !x ? d.opts : [...d.opts, [x, x]]}/></${Field}>`;
  if (d.kind === "strs") { const n = new TextEncoder().encode(x).length; return html`<${Field} label=${label} error=${err} hint=${n > 255 ? t("{n} bytes, will be split into {k} strings", { n, k: Math.ceil(n / 255) }) : ""}><${Area} mono rows=${Math.min(8, 2 + Math.floor(n / 70))} v=${x} set=${put}/></${Field}>`; }
  if (d.kind === "apl") return html`<${Field} label=${label} hint=${t("One range per line, ! excludes it.")}><${AplField} v=${x} set=${put}/></${Field}>`;
  const big = ["hex", "b64", "raw"].includes(d.kind) && d.key !== "ports", fx = d.kind === "host" ? fixHost(x) : x;
  const hint = d.kind === "host" && x && x !== "." ? (fx.endsWith(".") ? fx !== x ? t("Saved as {x}", { x: fx }) : "" : t("Means {x}", { x: fx === "@" ? zone.name + "." : `${fx}.${zone.name}.` })) : d.kind === "hex" && x ? t("{n} bytes", { n: Math.floor(x.replace(/[\s:]/g, "").length / 2) }) : "";
  return html`<${Field} label=${label} error=${err} hint=${hint}>${big ? html`<${Area} mono rows="3" v=${x} set=${put}/>` : ["host", "target", "mname"].includes(d.key) ? html`<${HostField} zone=${zone} v=${x} set=${put} full=${fx === "." ? "" : fx === "@" ? zone.name : fx.endsWith(".") ? fx : fx && `${fx}.${zone.name}`}/>` : (d.kind === "ip4" || d.kind === "ip6") && !zone.cloud ? html`<${IpField} six=${d.kind === "ip6"} v=${x} set=${put} placeholder=${d.ph || (d.kind === "ip4" ? "192.0.2.10" : "2001:db8::10")}/>` : html`<${In} mono v=${x} set=${put} placeholder=${d.ph || { ip4: "192.0.2.10", ip6: "2001:db8::10", host: "", types: "A AAAA MX" }[d.kind] || ""} inputmode=${/^u\d/.test(d.kind) ? "numeric" : undefined}/>`}</${Field}>`;
}

const fmtLine = (n, ttl, ty, rd, c) => { const pad = (s, w) => s + "\t".repeat(Math.max(1, Math.ceil((w - s.length) / 8))); return `${pad(n || "@", 32)}${ttl ? ttl + "\t" : ""}IN\t${ty}\t${rd}${c ? " ; " + c : ""}`; };

/** What DHCP knows about an address, so a record does not collide with it. */
function dhcpNote(ip) {
  const d = S.dhcp; if (!d || !ip) return null; const l = d.leases.find(x => x.ip === ip && x.active) || d.leases.find(x => x.ip === ip), v = s => s.split(".").reduce((a, b) => a * 256 + +b, 0);
  const pool = d.networks.some(n => n.ranges.some(([a, b]) => v(ip) >= v(a) && v(ip) <= v(b))), who = l && (l.host || l.comment || l.mac);
  const u = whois(ip); if (!l && u && !u.dns.length) return { kind: "", name: labelOf(u), text: usedBy(u) };
  if (l?.static) return { kind: "", name: labelOf(l), text: t("DHCP has a reservation for {x} here.", { x: who }) };
  if (l) return { kind: "bad", name: labelOf(l), text: t("DHCP currently lends this address to {x}. It may get another one later, make a reservation first.", { x: who }) };
  return pool ? { kind: "bad", text: t("This address is in a DHCP range, the router may give it to another device.") } : null;
}
const canonIp = ip => ip ? ip.includes(":") ? norm6(ip) : ip.trim() : "";
const usedBy = u => u.own ? t("This is an address of the router.") : t("This address is used on the network by {x}.", { x: u.host || u.identity || u.name });
function note6(ip) {
  const u = whois(ip); if (!u) return null;
  if (u.ips.find(a => a.ip === norm6(ip)).kind === "random") return { kind: "bad", name: labelOf(u), text: t("This is a temporary address of {x}. The device will change it, so it is not suitable for a record.", { x: u.host || u.name }) };
  return { kind: "", name: labelOf(u), text: usedBy(u) };
}
export function Editor({ e, close }) {
  const zones = S.zones.filter(z => z.type === "master" && !z.builtin && z.file_id);
  const [zid, szid] = useState(() => e.zone?.id || (zones.find(z => !z.name.endsWith(".arpa")) || zones[0])?.id);
  const zone = (!e.zone?.cloud && S.zones.find(z => z.id === zid)) || e.zone, rec = e.item, edit = !!rec, cloud = !!zone.cloud;
  const [type, sty] = useState(rec?.rtype || e.type || ""), [name, sn] = useState(rec ? rec.dispName ?? rec.name : e.name ?? ""), [own, st] = useState(rec ? rec.ttl || "" : null), ttl = own ?? prefill(zone.id), [com, sc] = useState(rec?.comment || "");
  const [v, sv] = useState(() => rec ? parseRdata(rec.rtype, rec.rdata) : { ...(type ? defaults(type) : {}), ...(e.values || {}) });
  const [help, sh] = useState(false), [tried, str] = useState(false), [more, sm] = useState([]), [ptrSet, sps] = useState(null);
  const orig = useMemo(() => rec ? { v: JSON.stringify(parseRdata(rec.rtype, rec.rdata)), ty: rec.rtype } : null, []);
  const pick = k => { sty(k); sv({ ...defaults(k), ...(k === "TXT" && !name ? {} : {}) }); sh(!!DESIGN[k] && k !== "A"); if (k === "SOA") sn("@"); };
  const oip = edit && /^A+$/.test(rec.rtype) ? canonIp(parseRdata(rec.rtype, rec.rdata).ip) : "", eip = /^A+$/.test(type) && v.ip && !validate(type, v).ip ? canonIp(v.ip) : "", od = useAddress(cloud ? "" : oip), nd = useAddress(!cloud && eip !== oip ? eip : "");
  if (!type) return html`<${Layer} kind="drawer" title=${t("New record")} close=${close}>${!e.zone && html`<${Field} label=${t("Zone")}><${Sel} v=${zid} set=${x => szid(+x)} opts=${zones.map(z => [z.id, z.name])}/></${Field}>`}<${TypePicker} onPick=${pick} only=${cloud ? zone.types : null}/></${Layer}>`;
  const info = rrInfo(type), errs = validate(type, v), raw = "$raw" in v, built = buildRdata(type, v);
  const rdata = orig && orig.ty === type && JSON.stringify(v) === orig.v ? rec.rdata : built;
  const nmErr = !name.trim() && !edit && type !== "SOA" ? "" : /[\s;()"]/.test(name.trim()) ? t("A name cannot contain spaces or quotes") : "";
  const ttlErr = ttl && !/^(\d+[smhdw]?)+$/i.test(ttl) ? t("Use a time such as 3600, 1h or 1w") : "";
  const nm = name.trim() || "@", fq = nm === "@" ? zone.name + "." : nm.endsWith(".") ? nm : `${nm}.${zone.name}.`;
  const ipv = type === "A" || type === "AAAA" ? v.ip?.trim() : "";
  const D = cloud && type === "A" ? null : DESIGN[type], lease = errs.ip || cloud ? null : type === "A" ? dhcpNote(ipv) : type === "AAAA" ? note6(ipv) : null, six = type === "AAAA" && !cloud && !edit && !ipv && name.trim() ? stable6(fq) : [];
  // editing an address or a name takes the reverse record along
  const nip = ipv && !errs.ip ? canonIp(ipv) : "";
  const lc = x => (x || "").toLowerCase().replace(/\.$/, ""), was = edit && (n => n === "@" || !n ? zone.name + "." : n.endsWith(".") ? n : `${n}.${zone.name}.`)(rec.dispName ?? rec.name), A = od && !od.error ? withDraft(od) : null, C = nip === oip ? A : nd && !nd.error ? withDraft(nd) : null;
  const lead = A?.ptr.find(p => lc(p.rdata) === lc(was)), there = C?.ptr.filter(p => lc(p.rdata) !== lc(was)) || [], synced = C?.ptr.some(p => lc(p.rdata) === lc(fq)), takePtr = ptrSet ?? (edit ? !!lead : !!C && !C.ptr.length);
  const submit = again => {
    str(true); if (Object.keys(errs).length || nmErr || ttlErr) return;
    const base = { name: nm, ttl: ttl.trim(), rtype: type, rdata, comment: com.trim() };
    if (edit) { if (rec.key) stage(zid, { ...base, op: "add", key: rec.key }); else if (rdata !== rec.rdata || type !== rec.rtype || nm !== (rec.dispName ?? rec.name) || base.ttl !== rec.ttl || base.comment !== rec.comment) stage(zid, { op: "update", id: rec.id, ...base }); }
    else stage(zid, { op: "add", ...base, ...(e.after ? { after: e.after } : {}) });
    more.forEach(r => stage(zid, { op: "add", ...base, rdata: r }));
    if (C && C.reverse && !synced && takePtr) { if (edit && lead && nip === oip) stage(...ptrTo(lead, fq)); else { if (edit && lead) stage(lead.zone_id, { op: "delete", id: lead.id, key: lead.key }); ptrAdd(nip, fq).forEach(([z, o]) => stage(z, o)); } }
    if (again) { toast(t("Record added to the draft")); sv(defaults(type)); sn(""); sc(""); str(false); sm([]); sps(null); } else close();
  };
  return html`<${Layer} kind="drawer" title=${edit ? t("Edit record") : t("New record")} close=${close} foot=${html`${edit && rec.rtype !== "SOA" ? html`<${Btn} kind="danger" icon="trash-2" onClick=${() => askDelete(zone, [rec], close)}>${t("Delete")}</${Btn}>` : null}<span class="grow small">${t("Nothing changes until you publish.")}</span>${!edit && html`<${Btn} cls="hide-s" onClick=${() => submit(true)}>${t("Add and continue")}</${Btn}>`}<${Btn} kind="primary" onClick=${() => submit(false)}>${edit ? t("Save to draft") : t("Add to draft")}</${Btn}>`}>
    ${cloud ? html`<${Note} icon="cloud"><p>${t("Public record of {z}. After publishing the whole internet sees it.", { z: zone.name })}</p></${Note}>` : null}<div class="row between wrap"><div class="row"><${Type} v=${type}/><span class="dim">${L(info)}</span></div>${type !== "SOA" && html`<${Btn} kind="quiet" cls="s" onClick=${() => { sty(""); }}>${t("Change type")}</${Btn}>`}</div>
    ${!e.zone && !edit && html`<${Field} label=${t("Zone")}><${Sel} v=${zid} set=${x => szid(+x)} opts=${zones.map(z => [z.id, z.name])}/></${Field}>`}
    ${type !== "SOA" && html`<${Field} label=${t("Name")} hint=${html`${t("Full name")}: <span class="mono">${fq}</span>`} error=${nmErr}><${In} mono v=${name} set=${sn} placeholder="@" data-focus=${!e.name && !edit ? "1" : undefined}/></${Field}>`}
    ${D && !raw ? html`<div class="helper"><div class="row between"><h3>${type === "A" ? t("Find a free address") : t("Designer")}</h3><${Btn} kind="quiet" cls="s" icon=${help ? "chevron-down" : "chevron-right"} onClick=${() => sh(!help)}>${help ? t("Hide") : t("Show")}</${Btn}></div>${help && html`<${D} type=${type} v=${v} put=${sv} name=${name} setName=${sn} zone=${zone} addMore=${edit ? null : l => { sm(l.filter(x => x !== rdata)); toast(t("{n} more records will be added with this one", { n: l.filter(x => x !== rdata).length })); }}/>`}</div>` : null}
    ${raw ? html`<${Field} label=${t("Value as written in the zone file")} error=${tried && errs.$raw && t(errs.$raw)}><${Area} mono rows="4" v=${v.$raw} set=${x => sv({ $raw: x })}/></${Field}>`
      : html`<div class="grid2">${info.fields.map(d => { const wide = !["u8", "u16", "u32", "enum", "ttl", "time"].includes(d.kind); const er = errs[d.key]; const ve = er && (tried || (v[d.key] && er !== "Enter a value")) ? vmsg(er) : ""; return html`<div key=${type + d.key} style=${wide ? "grid-column:1/-1;display:grid;gap:.9rem" : ""}><${FieldFor} d=${d} v=${v[d.key]} set=${x => sv(o => ({ ...o, [d.key]: x }))} err=${ve} zone=${zone} name=${nm}/></div>`; })}</div>`}
    ${six.length ? html`<${Note} icon="network"><p>${t("The device with this name uses these IPv6 addresses:")}</p><div class="row wrap">${six.map(a => html`<button type="button" class="btn s mono" key=${a} onClick=${() => sv(o => ({ ...o, ip: a }))}>${a}</button>`)}</div></${Note}>` : null}
    ${lease ? html`<${Note} kind=${lease.kind} icon="network"><p>${lease.text}</p>${lease.name && !name.trim() ? html`<div><${Btn} cls="s" onClick=${() => sn(lease.name)}>${t("Use {x}", { x: lease.name })}</${Btn}></div>` : null}</${Note}>` : null}
    ${C ? html`<div class="revbox"><div class="row between"><div class="row"><${Type} v="PTR"/><h3>${t("Address to name")}</h3></div><${Btn} kind="quiet" cls="s" onClick=${() => { close(); openHost(nip); }}>${t("Whole address")}</${Btn}></div>
      ${synced ? html`<p class="small"><${Ico} n="circle-check" cls="good"/> <span class="mono">${nip} → ${fq.slice(0, -1)}</span></p>` : !C.reverse ? html`<p class="small dim">${t("There is no reverse zone for this network, so no reverse record is possible.")}</p>`
        : html`<${Check} v=${takePtr} set=${sps}>${lead ? nip === oip ? t("Change the PTR record too") : t("Move the PTR record to the new address too") : there.length ? t("Add another PTR record") : t("Create a PTR record too")}</${Check}><p class="small dim mono">${nip} → ${nm === "@" && !name.trim() && type !== "SOA" ? "…" : fq.slice(0, -1)}</p>${there.length ? html`<p class="small dim">${t("The address already translates to {x}.", { x: there.map(p => lc(p.rdata)).join(", ") })}</p>` : null}`}</div>` : null}
    ${more.length ? html`<${Note}><p>${t("{n} more records will be added with this one", { n: more.length })}</p></${Note}>` : null}
    <div class="grid2"><${Field} label="TTL" hint=${t("Empty uses the zone default.")} error=${ttlErr}><${In} v=${ttl} set=${st} placeholder=${cloud ? "3600" : "1H"} list="ttls"/></${Field}>${cloud ? null : html`<${Field} label=${t("Comment")}><${In} v=${com} set=${sc}/></${Field}>`}</div><datalist id="ttls"><option value="60"/><option value="5m"/><option value="1h"/><option value="1d"/></datalist>
    <div class="field"><div class="row between"><span class="lab">${cloud ? t("The whole record") : t("Line in the file")}</span><${Btn} kind="quiet" cls="s" onClick=${() => raw ? sv(parseRdata(type, v.$raw)) : sv({ $raw: rdata })}>${raw ? t("Back to the form") : t("Edit as text")}</${Btn}></div><div class="preline">${cloud ? fmtLine(nm, ttl, type, rdata, com).replace(/\s*\t\s*/g, "  ") : fmtLine(nm, ttl, type, rdata, com)}</div></div>
  </${Layer}>`;
}
