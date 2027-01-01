// Editors for named.conf statements, driven by BIND's own grammar.
import { html, useState, useEffect, useMemo, Ico, Btn, Field, In, Area, Sel, Seg, Check, Chips, Layer, Empty, Note, Code, State, useApi, toast, fail } from "./ui.js";
import { t, lang } from "./i18n.js";
import { api, S } from "./state.js";
import { openReview } from "./review.js";
import { AllKeys } from "./keys.js";
let G = null; export const grammar = () => G ||= api("/grammar").catch(e => { G = null; throw e; });
export const D = g => (lang() === "cs" && g?.cs) || g?.en || "";
const q = s => /^[A-Za-z0-9_.:/-]+$/.test(s) ? s : `"${s.replace(/(["\\])/g, "\\$1")}"`;
const plain = s => s.kids && s.kids.every(k => !k.kids && k.words.length === 1) && !s.tail;
const body = (s, key) => s.text.slice(key.length).trim();
const listOf = s => s.kids.map(k => k.text);

/** Edits one statement. `s` is a parsed statement or null for a new one; `set(text|null)`. */
export function StmtEditor({ name, g, s, text, set, acls }) {
  const ty = g?.type, cur = text ?? s?.text ?? "", val = cur.slice(name.length).trim(), un = v => v.replace(/^"(.*)"$/s, "$1");
  const [rawMode, sr] = useState(false);
  const isList = (ty === "aml" || ty === "list") && /^[^{]*\{[^{}]*\}$/.test(val || "{}");
  if (!rawMode) {
    if (ty === "bool") return html`<${Seg} label=${name} v=${/^(yes|true|1)$/i.test(val) ? "yes" : val ? "no" : ""} set=${v => set(`${name} ${v}`)} opts=${[["yes", t("yes")], ["no", t("no")]]}/>`;
    if (ty?.enum) return html`<${Sel} aria-label=${name} v=${val} set=${v => set(`${name} ${v}`)} opts=${ty.enum.includes(val) || !val ? ty.enum : [val, ...ty.enum]}/>`;
    if (ty === "int" || ty === "duration" || ty === "size" || ty === "string") return html`<${In} mono aria-label=${name} v=${un(val)} set=${v => set(`${name} ${ty === "string" ? q(v) : v}`)} inputmode=${ty === "int" ? "numeric" : undefined}/>`;
    if (ty === "qstring" || ty === "qstring_none") return html`<${In} mono aria-label=${name} v=${un(val)} set=${v => set(`${name} ${ty === "qstring_none" && ["none", "hostname"].includes(v) ? v : `"${v.replace(/["\\]/g, "")}"`}`)}/>`;
    if (isList) { const m = (val || "{ }").match(/^([^{]*)\{(.*)\}$/s), items = m[2].split(";").map(x => x.trim()).filter(Boolean);
      return html`<div class="stack-s"><${Chips} label=${name} v=${items} set=${l => set(`${name} ${m[1]}{ ${l.map(x => x + ";").join(" ")} }`)} suggest=${ty === "aml" || /address/.test(g.syntax) ? ["any", "none", "localhost", "localnets", ...(acls || [])] : []}/>${m[1].trim() || /\[/.test(g.syntax) ? html`<div><${Btn} kind="quiet" cls="s" onClick=${() => sr(true)}>${t("Edit as text")}</${Btn}></div>` : null}</div>`; }
  }
  const n = cur.split("\n").length;
  return html`<div class="stack-s"><${Area} mono aria-label=${name} rows=${Math.min(16, Math.max(g?.block ? 4 : 1, n))} style=${n < 2 && !g?.block ? "min-height:0" : ""} v=${cur || name + " "} set=${set}/>${g?.syntax && html`<div class="hint small faint mono" style="overflow-wrap:anywhere">${g.syntax}${g.block ? " { … }" : ""}</div>`}</div>`;
}

/** A block such as options or a zone: list of its statements, plus everything else that could be set. */
export function BlockEditor({ file, path, stmt, g, hide = [], acls, reload, title }) {
  const [ch, sc] = useState({}), [add, sa] = useState([]), [f, sf] = useState(""), [cat, sg] = useState("set");
  useEffect(() => { sc({}); sa([]); }, [file.sha]);
  const have = new Set(stmt.kids.map(k => k.key).concat(add.map(a => a.key))), dirty = Object.keys(ch).length + add.length;
  const m = (k, o) => f.toLowerCase().split(/\s+/).every(w => (k + " " + D(o)).toLowerCase().includes(w));
  const cats = [["set", t("In use")], ["query", t("Queries")], ["access", t("Access")], ["transfer", t("Transfers")], ["dnssec", "DNSSEC"], ["server", t("Server")], ["other", t("Other")]];
  const catOf = (k, o) => /^(allow-|blackhole|match-|deny-|listen-on|keep-resp|no-case)/.test(k) ? "access" : ["dnssec", "transfer", "query", "server"].find(c => o.tags?.includes(c)) || "other";
  const avail = Object.entries(g).filter(([k, o]) => !hide.includes(k) && (!have.has(k) || o.flags?.includes("may occur multiple times")) && (f ? m(k, o) : catOf(k, o) === cat));
  const review = () => {
    const ops = Object.entries(ch).filter(([, v]) => v !== null).map(([i, v]) => ({ op: "set", path: [...path, +i], text: v })).concat(add.map(a => ({ op: "add", parent: path, text: a.text }))).concat(Object.entries(ch).filter(([, v]) => v === null).map(([i]) => +i).sort((a, b) => b - a).map(i => ({ op: "delete", path: [...path, i] })));
    openReview({ request: { conf: { [file.path]: { sha: file.sha, ops } } }, done: reload });
  };
  const flags = o => (o?.flags || []).filter(x => /deprecated|obsolete|experimental|not configured/.test(x)).map(x => html`<span class="tag warn">${t(x)}</span>`);
  return html`<div class="panel"><div class="ph">${title && html`<h2>${title}</h2>`}<${In} v=${f} set=${sf} placeholder=${t("Find a setting")} aria-label=${t("Find a setting")} style="max-width:300px"/>${dirty ? html`<${Btn} onClick=${() => { sc({}); sa([]); }}>${t("Discard")}</${Btn}><${Btn} kind="primary" onClick=${review}>${t("Review {n} changes", { n: dirty })}</${Btn}>` : null}</div>
    ${!f && html`<div class="tabs" style="padding:0 .6rem">${cats.map(([k, l]) => html`<button type="button" aria-selected=${String(cat === k)} onClick=${() => sg(k)}>${l}</button>`)}</div>`}
    ${(f || cat === "set") && stmt.kids.map((k, i) => hide.includes(k.key) || !m(k.key, g[k.key]) ? null : html`<div class=${"opt " + (ch[i] === null ? "gone" : i in ch ? "chg" : "")} key=${file.sha + i}><div><div class="k"><span>${k.key}</span>${flags(g[k.key])}</div><p class="dim small">${D(g[k.key])}</p></div><${StmtEditor} name=${k.key} g=${g[k.key]} s=${k} text=${ch[i] ?? undefined} set=${v => sc(o => { const n = { ...o }; if (v === k.text) delete n[i]; else n[i] = v; return n; })} acls=${acls}/>
      ${i in ch ? html`<${Btn} kind="quiet" cls="s sq" icon="undo-2" label=${t("Undo")} onClick=${() => sc(o => { const n = { ...o }; delete n[i]; return n; })}/>` : html`<${Btn} kind="quiet" cls="s sq" icon="trash-2" label=${t("Remove {x}", { x: k.key })} onClick=${() => sc(o => ({ ...o, [i]: null }))}/>`}</div>`)}
    ${add.map((a, i) => html`<div class="opt chg" key=${"a" + a.id}><div><div class="k"><span>${a.key}</span><span class="tag">${t("new")}</span></div><p class="dim small">${D(g[a.key])}</p></div><${StmtEditor} name=${a.key} g=${g[a.key]} text=${a.text} set=${v => sa(l => l.map((x, k) => k === i ? { ...x, text: v } : x))} acls=${acls}/><${Btn} kind="quiet" cls="s sq" icon="undo-2" label=${t("Undo")} onClick=${() => sa(l => l.filter((_, k) => k !== i))}/></div>`)}
    ${(f || cat !== "set") && avail.map(([k, o]) => html`<div class="opt" key=${"n" + k}><div><div class="k dim"><span>${k}</span>${flags(o)}</div><p class="dim small">${D(o)}</p></div><div class="small faint mono" style="overflow-wrap:anywhere;align-self:center">${o.syntax}${o.block ? " { … }" : ""}</div><${Btn} cls="s" icon="plus" onClick=${() => { sa(l => [...l, { key: k, id: Date.now(), text: k + " " + seed(o) }]); if (!f) sg("set"); }}>${t("Set")}</${Btn}></div>`)}
    ${f && !avail.length && !stmt.kids.some(k => m(k.key, g[k.key])) ? html`<${Empty}>${t("Nothing matches.")}</${Empty}>` : null}</div>`;
}
const seed = o => o.type === "bool" ? "yes" : o.type?.enum ? o.type.enum[0] : ["aml", "list"].includes(o.type) ? "{ }" : o.block ? "{\n\t" + Object.values(o.block).slice(0, 2).map(b => b.syntax + ";").join("\n\t") + "\n}" : "";

const NEWTYPES = { acl: n => `acl "${n}" {\n\t192.168.0.0/16;\n}`, view: n => `view "${n}" {\n\tmatch-clients { any; };\n\trecursion yes;\n}`, server: n => `server ${n} {\n\tedns yes;\n}`, primaries: n => `primaries "${n}" { 192.0.2.1; }`, "parental-agents": n => `parental-agents "${n}" { 192.0.2.1; }`,
  "dnssec-policy": n => `dnssec-policy "${n}" {\n\tkeys {\n\t\tcsk lifetime unlimited algorithm ecdsap256sha256;\n\t};\n\tdnskey-ttl 1h;\n\tmax-zone-ttl 1d;\n}`, tls: n => `tls "${n}" {\n\tcert-file "/etc/named/tls/fullchain.pem";\n\tkey-file "/etc/named/tls/privkey.pem";\n}`, http: n => `http "${n}" {\n\tendpoints { "/dns-query"; };\n}`,
  logging: () => `logging {\n\tchannel queries_log {\n\t\tfile "data/queries.log" versions 3 size 20m;\n\t\tprint-time yes;\n\t\tseverity info;\n\t};\n\tcategory queries { queries_log; };\n}`, controls: () => `controls {\n\tinet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; };\n}`, "statistics-channels": () => `statistics-channels {\n\tinet 127.0.0.1 port 8653 allow { 127.0.0.1; };\n}`,
  "trust-anchors": () => `trust-anchors {\n\t\n}`, include: n => `include "${n}"`, plugin: () => `plugin query "filter-aaaa.so" {\n\tfilter-aaaa-on-v4 yes;\n}`, dlz: n => `dlz "${n}" {\n\tdatabase "";\n}`, dyndb: n => `dyndb "${n}" "driver.so" {\n\t\n}` };
const NAMED = ["acl", "view", "server", "primaries", "parental-agents", "dnssec-policy", "tls", "http", "include", "dlz", "dyndb", "key"];

function NewStmt({ g, file, reload, close }) {
  const [k, sk] = useState("acl"), [n, sn] = useState(""), [tx, st] = useState(NEWTYPES.acl("internal")), [alg, sa] = useState("hmac-sha256"), [busy, sb] = useState(false);
  const build = async (kind = k, nm = n, al = alg) => { const d = { acl: "internal", key: "transfer-key", server: "192.0.2.1", view: "internal", include: "/etc/named/extra.conf" }[kind] || "example"; if (kind === "key") { sb(true); try { const { secret } = await api("/tools/tsig", { alg: al }); st(`key "${nm || d}" {\n\talgorithm ${al};\n\tsecret "${secret}";\n}`); } catch (e) { fail(e); } sb(false); } else st(NEWTYPES[kind](nm || d)); };
  return html`<${Layer} title=${t("New statement")} close=${close} width=${720} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${busy} onClick=${() => { close(); openReview({ request: { conf: { [file.path]: { sha: file.sha, ops: [{ op: "add", parent: [], text: tx }] } } }, done: reload }); }}>${t("Review")}</${Btn}>`}>
    <div class="grid2"><${Field} label=${t("Kind")}><${Sel} v=${k} set=${x => { sk(x); build(x); }} opts=${["key", ...Object.keys(NEWTYPES)].map(x => [x, `${x}: ${D(g.top[x]) || t("Loads another file")}`])}/></${Field}>${NAMED.includes(k) && html`<${Field} label=${k === "include" ? t("File") : t("Name")}><${In} mono v=${n} set=${x => { sn(x); if (k !== "key") build(k, x); else st(s => s.replace(/^key "[^"]*"/, `key "${x}"`)); }}/></${Field}>`}
    ${k === "key" && html`<${Field} label=${t("Algorithm")}><${Sel} v=${alg} set=${x => { sa(x); build(k, n, x); }} opts=${["hmac-sha256", "hmac-sha384", "hmac-sha512"]}/></${Field}>`}</div><${Field} label=${t("Statement")} hint=${g.top[k]?.syntax}><${Area} mono rows="9" v=${tx} set=${st}/></${Field}></${Layer}>`;
}
export const aclNames = files => files.flatMap(f => f.tree).filter(s => s.key === "acl").map(s => s.words[1]);

export function ConfigPage({ tab, setTab }) {
  const s = useApi(async () => { const [c, g] = await Promise.all([api("/conf"), grammar()]); return { ...c, g }; }, [S.rev]);
  const [nw, sn] = useState(false), [edit, se] = useState(null);
  return html`<div class="head"><div><h1>${t("Server configuration")}</h1><p>${t("Everything in named.conf. Settings you do not touch keep their exact text and position.")}</p></div>${s.data && html`<${Btn} icon="plus" onClick=${() => sn(true)}>${t("New statement")}</${Btn}>`}</div><${State} s=${s}>${() => {
    const { files, main, g } = s.data, mf = files.find(f => f.path === main), acls = aclNames(files), oi = mf.tree.findIndex(x => x.key === "options");
    const rest = files.flatMap(f => f.tree.map((x, i) => ({ f, x, i }))).filter(({ x }) => !["options", "zone", "include"].includes(x.key));
    const cur = tab || "options";
    return html`<div class="tabs" role="tablist">${[["options", t("Options")], ["blocks", t("Access lists, keys, logging and more")], ["keys", t("TSIG keys")], ["files", t("Files")]].map(([k, l]) => html`<button type="button" role="tab" aria-selected=${String(cur === k)} onClick=${() => setTab(k)}>${l}</button>`)}</div>
      ${cur === "options" ? oi >= 0 ? html`<${BlockEditor} file=${mf} path=${[oi]} stmt=${mf.tree[oi]} g=${g.top.options.block} acls=${acls} reload=${s.reload}/>` : html`<${Empty}>${t("named.conf has no options block.")}</${Empty}>`
        : cur === "keys" ? html`<${AllKeys}/>` : cur === "blocks" ? html`${rest.length ? html`<div class="panel">${rest.map(({ f, x, i }) => html`<div class="item" key=${f.path + i}><${Ico} n=${{ acl: "list", key: "key-round", logging: "file-text", view: "layers", "dnssec-policy": "shield", tls: "lock", http: "globe", "managed-keys": "key-round", "trust-anchors": "key-round" }[x.key] || "settings"}/><div class="grow"><div class="row wrap"><b class="mono">${x.words.join(" ")}</b><span class="dim small">${D(g.top[x.key])}</span></div><p class="faint small mono">${f.path}</p>
          ${x.key === "view" && g.top.view.block && f.writable ? null : html`<pre class="small mono dim" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:8.5rem;overflow:hidden;margin-top:.35rem;tab-size:4">${x.key === "key" ? x.text.replace(/secret\s+"[^"]*"/, 'secret "…"') : x.text}</pre>`}</div>
          ${f.writable ? html`<div class="row">${g.top[x.key]?.block && !plain(x) ? html`<${Btn} cls="s" onClick=${() => se({ f, x, i, form: true })}>${t("Form")}</${Btn}>` : null}<${Btn} cls="s" icon="pencil" onClick=${() => se({ f, x, i })}>${t("Edit")}</${Btn}><${Btn} cls="s sq" kind="quiet" icon="trash-2" label=${t("Remove {x}", { x: x.words.join(" ") })} onClick=${() => openReview({ request: { conf: { [f.path]: { sha: f.sha, ops: [{ op: "delete", path: [i] }] } } }, done: s.reload })}/></div>` : html`<span class="tag"><${Ico} n="lock"/>${t("read-only")}</span>`}</div>`)}</div>` : html`<${Empty}>${t("No other statements yet.")}</${Empty}>`}`
          : html`<${RawFiles} files=${files} reload=${s.reload}/>`}
      ${nw && html`<${NewStmt} g=${g} file=${mf} reload=${s.reload} close=${() => sn(false)}/>`}
      ${edit && html`<${EditStmt} o=${edit} g=${g} acls=${acls} reload=${s.reload} close=${() => se(null)}/>`}`;
  }}</${State}>`;
}
function EditStmt({ o, g, acls, reload, close }) {
  const [tx, st] = useState(o.x.text); const isAcl = o.x.key === "acl" && plain(o.x);
  if (o.form) return html`<${Layer} title=${o.x.words.join(" ")} close=${close} width=${1000}><${BlockEditor} file=${o.f} path=${[o.i]} stmt=${o.x} g=${g.top[o.x.key].block} hide=${["zone"]} acls=${acls} reload=${() => { close(); reload(); }}/></${Layer}>`;
  return html`<${Layer} title=${o.x.words.join(" ")} close=${close} width=${720} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${tx === o.x.text} onClick=${() => { close(); openReview({ request: { conf: { [o.f.path]: { sha: o.f.sha, ops: [{ op: "set", path: [o.i], text: tx }] } } }, done: reload }); }}>${t("Review")}</${Btn}>`}>
    ${isAcl ? html`<${Chips} v=${(tx.match(/\{(.*)\}/s)?.[1] || "").split(";").map(x => x.trim()).filter(Boolean)} set=${l => st(`acl ${/^[\w-]+$/.test(o.x.words[1]) ? `"${o.x.words[1]}"` : JSON.stringify(o.x.words[1])} {\n${l.map(x => "\t" + x + ";\n").join("")}}`)} suggest=${["any", "none", "localhost", "localnets", ...acls]} label=${t("Members")}/>` : null}
    <${Field} label=${t("Statement")}><${Area} mono rows=${Math.min(24, tx.split("\n").length + 2)} v=${tx} set=${st}/></${Field}></${Layer}>`;
}
function RawFiles({ files, reload }) {
  const [p, sp] = useState(files[0].path), f = files.find(x => x.path === p) || files[0], [tx, st] = useState(f.text);
  useEffect(() => st(f.text), [f.path, f.sha]);
  return html`<div class="stack"><div class="row wrap"><div style="min-width:min(420px,100%)"><${Sel} aria-label=${t("File")} v=${p} set=${sp} opts=${files.map(x => [x.path, x.path + (x.writable ? "" : ` (${t("read-only")})`)])}/></div><span class="grow"></span>${tx !== f.text && html`<${Btn} onClick=${() => st(f.text)}>${t("Discard")}</${Btn}><${Btn} kind="primary" onClick=${() => openReview({ request: { conf: { [f.path]: { sha: f.sha, text: tx } } }, done: reload })}>${t("Review changes")}</${Btn}>`}</div><${Code} v=${tx} set=${st} readonly=${!f.writable}/></div>`;
}
