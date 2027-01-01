// Backups: whole backups sent to targets, their schedule, test, and restore.
import { html, useState, useEffect, useRef, Ico, Btn, Field, In, Area, Sel, Check, Layer, Note, Empty, State, useApi, toast, fail, confirm, copy, download, pickFile } from "./ui.js";
import { t, lang, dt, nf } from "./i18n.js";
import { S, api, set, translateError as te } from "./state.js";

const KIND = () => ({
  local: ["server", t("Folder on this server"), t("A local folder or a mounted disk. The quickest one, but it does not survive a failure of the server.")],
  sftp: ["terminal", "SFTP", t("A server with SSH, a NAS or a hosting. The best choice.")],
  scp: ["terminal", "SCP", t("A server with SSH that has no SFTP.")],
  ftps: ["lock", "FTPS", t("FTP encrypted with TLS.")],
  ftp: ["network", "FTP", t("Without encryption, only for your own network.")],
  smb: ["database", "SMB", t("A shared folder of Windows, Samba or a NAS.")]
});
const kindOf = k => KIND()[k === "folder" ? "local" : k];
const STEP = () => ({ collect: t("Collecting the files"), database: t("Copying the database"), files: t("Packing the files"), lock: t("Locking with the password"), send: t("Sending to {x}"), fetch: t("Fetching the backup"), open: t("Opening the backup"), check: t("Checking the contents"), before: t("Saving what is here now"), restore: t("Putting the data back"), load: t("Loading DNS files"), upload: t("Uploading the file…") });
const CHECK = () => ({ fetch: t("Fetched from the place"), open: t("The password opens it"), files: t("Opens, all files are complete"), database: t("The database reads to its end"), rows: t("No row is missing"), admin: t("An administrator is in it"), key: t("Stored passwords and keys open"), config: t("The configuration of Aerie and BIND is in it"), zones: t("BIND can read all zones"), package: t("The installation package is in it") });
const TRIED = () => ({ open: t("signing in"), write: t("writing"), list: t("listing"), read: t("reading"), delete: t("removing") });
const DAYS = () => [...Array(7)].map((_, i) => new Date(2024, 0, 1 + i).toLocaleDateString(lang(), { weekday: "long" }));
export const size = n => n < 1024 ? `${nf(n)} B` : n < 1048576 ? `${nf(Math.ceil(n / 1024))} kB` : n < 1073741824 ? `${nf(Math.round(n / 104857.6) / 10)} MB` : `${nf(Math.round(n / 107374182.4) / 10)} GB`;
const when = s => dt(s * 1000), day = d => new Date(d).toLocaleDateString(lang());
const PORT = { sftp: 22, scp: 22, ftps: 21, ftp: 21, smb: 445 };
const where = x => { if (x.kind === "local" || x.kind === "folder") return x.path; const port = x.port === PORT[x.kind] ? "" : ":" + x.port; return x.kind === "smb" ? `\\\\${x.host}${port}\\${x.share}${x.path ? "\\" + x.path.replace(/^[/\\]+/, "").replaceAll("/", "\\") : ""}` : `${x.user ? x.user + "@" : ""}${x.host}${port}${x.path ? (x.path[0] === "/" ? "" : "/") + x.path : ""}`; };
const rb = (act, d = {}) => api("/rbackup/" + act, d);
const save = (text, name) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text])); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); };
export const Switch = ({ v, set, label, ...p }) => html`<button type="button" role="switch" class="switch" aria-checked=${String(!!v)} aria-label=${label} title=${label} onClick=${() => set(!v)} ...${p}><i></i></button>`;
const Tag = ({ c = "", children }) => html`<span class=${"tag " + c}>${children}</span>`;

export function Backups() {
  const s = useApi(() => api("/rbackup")), [job, sj] = useState(null), [layer, sl] = useState(null), alive = useRef(true), busy = !!job?.running, shut = () => sl(null);
  useEffect(() => () => { alive.current = false; }, []);
  useEffect(() => { if (s.data && S.me && !!S.me.backup !== s.data.problem) { S.me.backup = s.data.problem; set({}); } }, [s.data]);
  /** Follows a task to its end and returns its result. */
  const follow = async first => {
    let j = first, lost = 0;
    while (j.running && alive.current) {
      sj(j); await new Promise(r => setTimeout(r, 700));
      try { j = await rb("job"); lost = 0; } catch (e) { if (e.status === 401 || ++lost > 20) { sj(null); throw e; } }
    }
    if (alive.current) { sj(null); s.reload(); }
    if (j.error) throw new Error(te(j.error));
    return j.result;
  };
  const task = async (act, d) => follow(await rb(act, d));
  useEffect(() => { if (s.data?.job.running && !job) follow(s.data.job).catch(fail); }, [s.data]);
  const now = async () => { try { const r = await task("run"), v = r.verified; !r.ok ? fail(r.targets.length ? t("The last backup has not reached every place") : te(r.error)) : v && !v.ok ? fail(t("The backup cannot be restored: {e}", { e: te(v.error) })) : toast(v ? t("The backup is done and can be restored") : t("The backup is done")); } catch (e) { fail(e); } };
  const tryIt = async (id, name) => { shut(); try { const r = await task("verify", { id, name }); r.ok ? toast(t("The backup can be restored")) : fail(t("The backup cannot be restored: {e}", { e: te(r.error) })); } catch (e) { fail(e); } };
  const take = async (id, name) => { shut(); try { const r = await task("download", { id, name }); download("/api/rbackup/file?id=" + r.id); } catch (e) { fail(e); } };
  const open = async (src, password = "") => { shut(); try { sl({ k: "restore", i: await task("inspect", { ...src, password }), src }); } catch (e) { if (e.message === t("The password does not open this backup, or the file is damaged")) sl({ k: "password", src, error: password ? e.message : "" }); else fail(e); } };
  const upload = f => { (async () => {
    let id = ""; const part = 4 << 20;
    try {
      for (let pos = 0; pos < f.size || !id; pos += part) {
        sj({ running: true, step: "upload", n: f.size ? pos / f.size : 0, of: 1 });
        const data = await new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result.split(",")[1] || ""); r.onerror = no; r.readAsDataURL(f.slice(pos, pos + part)); });
        id = (await rb("upload", { id, pos, name: f.name, data })).id;
      }
      sj(null); await open({ upload: id });
    } catch (e) { sj(null); fail(e); }
  })(); };
  const act = async (a, d, m) => { try { await rb(a, d); m && toast(m); } catch (e) { fail(e); } s.reload(); };
  return html`<div class="head"><div><h1>${t("Backups")}</h1><p class="dim" style="max-width:90ch">${t("A backup holds everything: the database with users, settings and history, all keys and certificates, the whole BIND configuration with every zone, the settings of the server and the installation package. It is locked with your password and goes to every place that is switched on.")}</p></div></div>
  <${State} s=${s}>${() => { const d = s.data, c = d.settings, on = d.targets.filter(x => x.enabled), last = d.runs[0], tried = d.verified[0], ready = on.length && c.locked;
    const [look, title] = !c.locked ? ["warn", t("Set a password of the backups first")] : !on.length ? ["warn", t("Add a place where the backups go")] : !last ? ["warn", t("No backup has been made yet")] : last.ok ? ["good", t("The last backup has reached every place")] : ["bad", last.targets.length ? t("The last backup has not reached every place") : t("The last backup failed")];
    const facts = [[t("Last"), last ? when(last.at) + (last.size ? " · " + size(last.size) : "") : t("never")], [t("Next"), d.next ? dt(d.next) : t("only by hand"), c.enabled ? "" : "warn"], [t("Locked"), c.locked ? t("with a password (AES-256)") : t("no password"), c.locked ? "good" : "bad"], [t("Places"), t("{a} of {b} switched on", { a: on.length, b: d.targets.length })], [t("Tried"), tried ? `${tried.ok ? t("can be restored") : t("cannot be restored")} · ${when(tried.at)}` : t("never"), tried ? tried.ok ? "good" : "bad" : ""]];
    return html`<div class="stack bkp"><section class=${"panel hero " + look}><div class="pb stack"><h2>${title}</h2>
      ${last && !last.ok && !last.targets.length && ready ? html`<p class="bad" style="overflow-wrap:anywhere">${te(last.error)}</p>` : null}
      <dl class="facts2">${facts.map(([k, v, x]) => html`<div><dt>${k}</dt><dd class=${x || ""}>${v}</dd></div>`)}</dl>
      ${d.fails ? html`<p class="dim small">${t("A failed scheduled backup is repeated every hour, at most three times.")}</p>` : null}
      ${busy && html`<${Progress} j=${job}/>`}${!d.tools.openssl && html`<p class="bad">${te("a program is missing on this server: openssl")}</p>`}
      <div class="row wrap hero-b"><${Btn} kind="primary" disabled=${busy || !ready} onClick=${now}>${t("Back up now")}</${Btn}><${Btn} disabled=${busy || !ready} onClick=${() => tryIt()}>${t("Try the newest")}</${Btn}><${Btn} disabled=${busy || !c.locked} onClick=${() => take()}>${t("Download here")}</${Btn}><${Btn} disabled=${busy} onClick=${() => pickFile(".enc,.gz", upload)}>${t("Restore from a file…")}</${Btn}><${Btn} onClick=${() => sl({ k: "guide" })}>${t("How to restore")}</${Btn}></div></div></section>
    <${Plan} d=${d} reload=${s.reload} ask=${() => sl({ k: "newpw" })}/>
    <section class="panel"><div class="ph"><h2>${t("Where they go")}</h2><${Btn} kind=${d.targets.length ? "" : "primary"} cls="s" onClick=${() => sl({ k: "kind" })}>${t("Add a place")}</${Btn}></div>
      ${d.targets.length ? html`<div class="pb targets">${d.targets.map(x => html`<${Place} key=${x.id} x=${x} d=${d} busy=${busy} act=${act} show=${sl} reload=${s.reload}/>`)}</div>` : html`<${Empty}>${t("No places yet. Add a folder of this server or another server.")}</${Empty}>`}
      ${on.length && on.every(x => x.kind === "local") ? html`<div class="pb"><${Note} icon="triangle-alert"><p>${t("The backups are only on this server. When its disk fails, they are lost with it. Add another server too.")}</p></${Note}></div>` : null}</section>
    ${d.verified.length ? html`<section class="panel"><div class="ph"><h2>${t("Tried backups")}</h2><${Btn} cls="s" onClick=${() => act("forget", { list: "verified" })}>${t("Clear the list")}</${Btn}></div>${d.verified.slice(0, 10).map((v, i) => html`<details class="item tried" key=${v.at} open=${!i && !v.ok}><summary><b class=${v.ok ? "good" : "bad"}>${v.ok ? t("can be restored") : t("cannot be restored")}</b><span class="mono small" style="overflow-wrap:anywhere">${v.name || "–"}</span><span class="dim small">${[v.target, when(v.at), v.by || t("schedule")].join(" · ")}</span></summary><ul class="stack-s small">${v.checks.map(c => html`<li class=${c.ok ? "" : "bad"}>${c.ok ? "✓" : "✗"} ${CHECK()[c.k]}${c.said ? html` <span class="dim">${!c.ok ? te(c.said) : c.k === "fetch" ? size(+c.said) : /^\d+$/.test(c.said) ? nf(+c.said) : c.said}</span>` : null}</li>`)}</ul></details>`)}</section>` : null}
    <section class="panel"><div class="ph"><h2>${t("What was sent")}</h2>${d.runs.length ? html`<${Btn} cls="s" onClick=${() => act("forget", { list: "runs" })}>${t("Clear the list")}</${Btn}>` : null}</div>${d.runs.length ? html`<div class="tw"><table class="runs"><thead><tr><th>${t("Time")}</th><th>${t("File")}</th><th>${t("Size")}</th><th>${t("Reached")}</th><th>${t("User")}</th><th></th></tr></thead><tbody>${d.runs.map(r => html`<tr key=${r.at}><td class="num small nowrap">${when(r.at)}</td>
      <td>${r.name && html`<span class="mono small">${r.name}</span>`}${!r.targets.length && r.error ? html`<div class="bad small">${te(r.error)}</div>` : null}${r.skipped?.length ? html`<div class="warn small">${t("Could not be stored: {l}", { l: r.skipped.join(", ") })}</div>` : null}</td><td class="num small nowrap">${r.size ? size(r.size) : "–"}</td>
      <td><div class="row wrap" style="gap:.35rem">${r.targets.map(x => html`<${Tag} c=${x.ok ? "good" : "bad"}>${x.ok ? "✓" : "✗"} ${x.name}</${Tag}>`)}</div>${r.targets.filter(x => !x.ok || x.warning).map(x => html`<div class=${"small " + (x.ok ? "warn" : "bad")} style="overflow-wrap:anywhere">${x.name}: ${x.ok ? t("old backups could not be removed: {e}", { e: te(x.warning) }) : te(x.error)}</div>`)}</td>
      <td class="small">${r.by || t("schedule")}</td><td class="acts"><${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Remove")} onClick=${() => act("forget", { list: "runs", at: r.at })}/></td></tr>`)}</tbody></table></div>` : html`<${Empty}>${t("Nothing yet.")}</${Empty}>`}</section></div>
    ${layer?.k === "kind" && html`<${Layer} title=${t("Add a place")} width=${760} close=${shut}><div class="kinds">${Object.entries(KIND()).map(([k, [ic, n, h]]) => html`<button type="button" onClick=${() => sl({ k: "edit", x: { kind: k, name: "", enabled: true, path: k === "local" ? d.local : "", host: "", user: "", port: PORT[k], passive: true, encrypt: true, check: "system" } })}><span class="target-ic"><${Ico} n=${ic}/></span><span><b>${n}</b><span class="small dim" style="display:block">${h}</span></span></button>`)}</div></${Layer}>`}
    ${layer?.k === "edit" && html`<${Target} x=${layer.x} tried=${layer.r} folder=${d.local} close=${() => { shut(); s.reload(); }} reload=${s.reload}/>`}
    ${layer?.k === "there" && html`<${There} x=${layer.x} first=${layer.l} close=${shut} open=${n => open({ id: layer.x.id, name: n })} tryIt=${n => tryIt(layer.x.id, n)} take=${n => take(layer.x.id, n)}/>`}
    ${layer?.k === "newpw" && html`<${NewPassword} c=${c} close=${shut} done=${() => { shut(); s.reload(); }}/>`}
    ${layer?.k === "password" && html`<${AskPassword} error=${layer.error} close=${shut} done=${p => open(layer.src, p)}/>`}
    ${layer?.k === "restore" && html`<${Restore} i=${layer.i} before=${d.before} close=${shut} task=${task}/>`}
    ${layer?.k === "guide" && html`<${Guide} close=${shut}/>`}`; }}</${State}>`;
}

function Progress({ j }) {
  const up = j.step === "upload", k = Math.min(Math.floor(j.n) + 1, j.of);
  return html`<div class="stack-s" role="status"><div class="row"><b class="grow">${(STEP()[j.step] || t("Working")).replace("{x}", j.what || "")}</b>${!up && html`<span class="dim">${t("Step {a} of {b}", { a: k, b: j.of })}</span>`}</div><div class="going-bar"><i style=${`width:${Math.max(6, Math.round(100 * (up ? j.n : (j.n + .5) / j.of)))}%`}></i></div></div>`;
}

/** When, how many and the password. Every change is saved at once. */
function Plan({ d, reload, ask }) {
  const c = d.settings, every = !c.enabled ? "off" : c.weekday < 0 ? "day" : "week";
  const change = async o => { try { await rb("settings", { ...c, ...o, password: "" }); toast(t("Saved")); } catch (e) { fail(e); } reload(); };
  const num = (k, min, max) => html`<input class="in" type="number" min=${min} max=${max} required value=${c[k]} onChange=${e => e.target.reportValidity() && change({ [k]: +e.target.value })}/>`;
  return html`<section class="panel"><div class="ph"><h2>${t("When, how many and the password")}</h2></div><div class="pb fields3">
    <${Field} label=${t("How often")} hint=${t("A backup to every place that is switched on.")}><${Sel} v=${every} set=${v => change(v === "off" ? { enabled: false } : { enabled: true, weekday: v === "day" ? -1 : Math.max(0, c.weekday) })} opts=${[["off", t("Never")], ["day", t("Every day")], ["week", t("Every week")]]}/></${Field}>
    ${every === "week" && html`<${Field} label=${t("Day")}><${Sel} v=${c.weekday} set=${v => change({ weekday: +v })} opts=${DAYS().map((n, i) => [i, n])}/></${Field}>`}
    ${every !== "off" && html`<${Field} label=${t("Time")} hint=${t("Time of the server, it is {a} there now ({b}).", { a: d.now, b: d.zone })}><input class="in" type="time" required value=${c.time} onChange=${e => e.target.value && change({ time: e.target.value.slice(0, 5) })}/></${Field}>`}
    <${Field} label=${t("Backups kept at each place")} hint=${t("The oldest ones go first, the newest one never.")}>${num("keep", 1, 1000)}</${Field}>
    <${Field} label=${t("And none older than (days)")} hint=${t("0: only the number decides.")}>${num("keep_days", 0, 3650)}</${Field}>
    <${Field} label=${t("Try backups")} hint=${t("Fetches the newest backup and checks that it can be restored. Nothing is changed.")}><${Sel} v=${c.verify} set=${v => change({ verify: v })} opts=${[["off", t("Never")], ["after", t("After every backup")], ["weekly", t("Once a week")]]}/></${Field}>
    <div class="field"><span class="lab">${t("The log of DNS queries too")}</span><${Switch} v=${c.log} label=${t("The log of DNS queries too")} set=${v => change({ log: v })}/><div class="hint">${t("Everything else is always in the backup. The log only makes it larger.")}</div></div>
    <div class="field"><span class="lab">${t("Password of the backups")}</span><div class="row"><span class=${c.locked ? "good" : "bad"}>${c.locked ? t("set") : t("not set")}</span><${Btn} cls="s" kind=${c.locked ? "" : "primary"} onClick=${ask}>${c.locked ? t("Change") : t("Set")}</${Btn}></div><div class="hint">${t("Keep it outside this server too. Nobody can open the backups without it, not even you.")}</div></div></div></section>`;
}
function NewPassword({ c, close, done }) {
  const [a, sa] = useState(""), [b, sb] = useState(""), [see, ss] = useState(false), [err, se] = useState("");
  const strong = () => { const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"; let p = ""; while (p.length < 24) for (const x of crypto.getRandomValues(new Uint8Array(32))) if (x < 228 && p.length < 24) p += abc[x % 57]; sa(p); sb(p); ss(true); copy(p); }; // no letter is more likely than another
  const store = async () => { if (a !== b) return se(t("The passwords differ.")); try { await rb("settings", { ...c, password: a }); toast(t("Saved")); done(); } catch (e) { se(te(e.message)); } };
  const f = (v, s) => html`<input class="in mono" type=${see ? "text" : "password"} autocomplete="new-password" minlength="10" maxlength="200" value=${v} onInput=${e => { s(e.target.value); se(""); }}/>`;
  return html`<${Layer} title=${t("Password of the backups")} width=${520} close=${close} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${a.length < 10 || !b} onClick=${store}>${t("Save")}</${Btn}>`}><p class="dim">${t("Every new backup is locked with it. Older backups keep the password they were made with. Write it down somewhere else than on this server.")}</p>
    <${Field} label=${t("Password")} hint=${t("At least 10 characters.")}>${f(a, sa)}</${Field}><${Field} label=${t("Password again")} error=${err}>${f(b, sb)}</${Field}><${Check} v=${see} set=${ss}>${t("Show the password")}</${Check}><div><${Btn} cls="s" icon="key-round" onClick=${strong}>${t("Make a strong one and copy it")}</${Btn}></div></${Layer}>`;
}

/* ---- places ---- */
function tags(x) {
  const T = (l, c) => html`<${Tag} c=${c}>${l}</${Tag}>`;
  if (x.kind === "local") return T(t("only on this server"), "warn");
  if (x.kind === "folder") return T(t("mounted disk"), "good");
  return [x.has_password && T(t("password")), x.has_key && T(t("SSH key")), ["sftp", "scp"].includes(x.kind) && (x.hostkey ? T(t("server is trusted"), "good") : T(t("server not confirmed yet"), "bad")), x.kind === "ftp" && T(t("not encrypted"), "warn"),
    x.kind === "ftps" && T({ system: t("TLS certificate checked"), ca: t("own authority"), pin: t("one certificate only"), none: t("certificate not checked") }[x.check], x.check === "none" ? "bad" : "good"), x.client_cert && T(t("client certificate")), x.kind === "smb" && (x.encrypt ? T(t("encrypted SMB"), "good") : T(t("not encrypted"), "warn"))].filter(Boolean);
}
function Place({ x, d, busy, act, show, reload }) {
  const [b, sb] = useState(""), K = kindOf(x.kind), r = x.last;
  const attempt = async () => { sb("try"); try { const r = await rb("test", { id: x.id }); r.ok ? toast(`${x.name}: ${t("It works.")}`) : show({ k: "edit", x, r }); } catch (e) { fail(e); } sb(""); reload(); }; // everything needed to put it right is in the editor
  const there = async () => { sb("there"); try { show({ k: "there", x, l: (await rb("list", { id: x.id })).items }); } catch (e) { fail(e); } sb(""); };
  return html`<article class=${"target" + (x.enabled ? "" : " off")}><div class="row"><span class="target-ic"><${Ico} n=${K[0]}/></span><div class="grow" style="min-width:0"><b style="display:block;overflow-wrap:anywhere">${x.name}</b><span class="dim small">${K[1]}</span></div><${Switch} v=${x.enabled} label=${`${t("Backups go here")}: ${x.name}`} set=${v => act("switch", { id: x.id, enabled: v })}/></div>
    <p class="mono small" style="overflow-wrap:anywhere">${where(x)}</p><div class="row wrap" style="gap:.35rem">${tags(x)}</div>
    <div class="stack-s">${!r ? html`<p class="dim small">${t("Nothing sent here yet")}</p>` : r.ok ? html`<p class="good small">✓ ${when(r.at)} · ${size(r.size)}</p>` : html`<p class="bad small" style="overflow-wrap:anywhere">✗ ${when(r.at)}: ${te(r.error)}</p>`}${x.kind === "smb" && !d.tools.smbclient ? html`<p class="bad small">${te("a program is missing on this server: smbclient (dnf install samba-client)")}</p>` : null}</div>
    <div class="row wrap target-acts"><${Btn} cls="s" disabled=${!!b} onClick=${attempt}>${b === "try" ? t("Working") : t("Try")}</${Btn}><${Btn} cls="s" onClick=${() => show({ k: "edit", x })}>${t("Edit")}</${Btn}><${Btn} cls="s" disabled=${busy || !!b} onClick=${there}>${b === "there" ? t("Working") : t("Backups there")}</${Btn}><span class="grow"></span><${Btn} kind="quiet" cls="s sq" icon="trash-2" label=${`${t("Remove")}: ${x.name}`} onClick=${async () => await confirm({ title: t("Remove the place {x}?", { x: x.name }), text: t("Backups will not go there any more. Those that are there stay."), yes: t("Remove"), danger: true }) && act("remove", { id: x.id })}/></div></article>`;
}

/** The editor of one place. Keys belong to a saved place, so their buttons save it first. */
function Target({ x, tried, folder, close, reload }) {
  const [f, sf] = useState({ password: "", ...x }), [r, sr] = useState(tried || null), [b, sb] = useState(false), [own, so] = useState(null), top = useRef();
  useEffect(() => { if (r) top.current?.closest(".ob").scrollTo(0, 0); }, [r]);
  const u = (k, v) => sf(o => ({ ...o, [k]: v })), k = f.kind, ssh = k === "sftp" || k === "scp", ftp = k === "ftp" || k === "ftps", dir = k === "local" || k === "folder", K = kindOf(k);
  const take = o => { sf({ ...o, password: "" }); return o; };
  const store = async () => { const o = take((await rb("target", f)).target); reload(); return o; };
  const run = async fn => { sb(true); try { await fn(); } catch (e) { fail(te(e.message)); } sb(false); };
  const attempt = (o = f) => run(async () => { sr(await rb("test", o).catch(e => ({ ok: false, error: e.message, steps: [] }))); });
  const doIt = (act, d) => run(async () => { const o = await store(); take((await rb(act, { id: o.id, ...d })).target); so(null); reload(); });
  const trust = () => run(async () => { const o = await store(), n = take((await rb("hostkey", { id: o.id, do: "trust", fingerprints: r.hostkey })).target); reload(); sr(await rb("test", { id: n.id })); });
  const inp = (key, label, p = {}, hint) => html`<${Field} label=${label} hint=${hint}><${In} v=${f[key] ?? ""} set=${v => u(key, v)} ...${p}/></${Field}>`;
  const secret = p => html`<input class="in" type="password" autocomplete="new-password" ...${p}/>`;
  const cmd = f.pub && `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${f.pub}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`, forget = (act, label = t("Forget")) => html`<${Btn} cls="s" kind="danger" disabled=${b} onClick=${() => doIt(act, { do: "forget" })}>${label}</${Btn}>`;
  const ownForm = (act, title, hint, accept) => own?.act === act && html`<${Field} label=${title} hint=${hint}><${Area} mono rows="5" v=${own.text} set=${v => so({ ...own, text: v })} placeholder="-----BEGIN …"/></${Field}><div><${Btn} cls="s" onClick=${() => pickFile(accept, z => { z.arrayBuffer().then(q => { const raw = new Uint8Array(q), s = new TextDecoder().decode(raw); so({ ...own, text: s.includes("-----BEGIN") ? s : btoa(String.fromCharCode(...raw)) }); }); })}>${t("Choose a file")}</${Btn}></div><${Field} label=${t("Password of the key, if it has one")}>${secret({ value: own.password, onInput: e => so({ ...own, password: e.target.value }) })}</${Field}>
    <div class="row"><${Btn} cls="s" kind="primary" disabled=${b || !own.text.trim()} onClick=${() => doIt(act, act === "key" ? { do: "own", text: own.text, password: own.password } : { do: "own", data: own.text.includes("-----BEGIN") ? btoa(own.text) : own.text.trim(), password: own.password })}>${t("Save")}</${Btn}><${Btn} cls="s" onClick=${() => so(null)}>${t("Cancel")}</${Btn}></div>`;
  const seen = r && !r.ok && r.server_cert && k === "ftps" && f.check !== "none";
  return html`<${Layer} title=${f.name || K[1]} width=${800} close=${close} foot=${html`<${Btn} onClick=${close}>${t("Close")}</${Btn}><span class="grow"></span><${Btn} disabled=${b} onClick=${() => attempt()}>${b ? t("Working") : t("Try")}</${Btn}><${Btn} kind="primary" disabled=${b} onClick=${() => run(async () => { await store(); toast(t("Saved")); close(); })}>${t("Save")}</${Btn}>`}>
    <span ref=${top} hidden></span>${r?.ok ? html`<${Note} kind="good"><p><b>${t("It works.")}</b> ${t("A small file was written, read and removed.")}</p></${Note}>` : r && !r.hostkey ? html`<${Note} kind="bad"><p style="overflow-wrap:anywhere"><b>${t("It does not work.")}</b> ${te(r.error)}</p>${r.steps?.length ? html`<p class="dim small">${t("Went well: {l}", { l: r.steps.map(z => TRIED()[z]).join(", ") })}</p>` : null}${f.hostkey && r.error === "the server shows a different host key than the trusted one" ? html`<div><${Btn} cls="s" kind="danger" disabled=${b} onClick=${() => { sr(null); doIt("hostkey", { do: "forget" }); }}>${t("Forget the old key of the server")}</${Btn}></div>` : null}</${Note}>` : null}
    ${r?.hostkey && html`<${Note} icon="key-round"><p><b>${t("The server shows this key for the first time:")}</b></p>${r.hostkey.map(z => html`<p class="mono small" style="overflow-wrap:anywhere">${z}</p>`)}<p>${t("Compare it with the output of this command on the server:")} <span class="mono small">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</span></p><div><${Btn} kind="primary" cls="s" disabled=${b} onClick=${trust}>${t("It is my server, trust it")}</${Btn}></div></${Note}>`}
    ${seen && html`<${Note} icon="shield"><p><b>${t("The server has shown this certificate:")}</b></p><p>${r.server_cert.subject} · ${t("valid until {d}", { d: day(r.server_cert.until) })}</p><p class="mono small" style="overflow-wrap:anywhere">${r.server_cert.fingerprint}</p><p>${t("If the server is yours, trust exactly this certificate. When it is replaced, you will have to confirm the new one.")}</p><div><${Btn} kind="primary" cls="s" disabled=${b} onClick=${() => { const o = { ...f, check: "pin", pin: r.server_cert.fingerprint }; sf(o); attempt(o); }}>${t("Trust this certificate")}</${Btn}></div></${Note}>`}
    <div class="grid2">${inp("name", t("Name"), { placeholder: K[1], maxlength: 60 })}<div class="field"><span class="lab">${t("Backups go here")}</span><${Switch} v=${f.enabled} label=${t("Backups go here")} set=${v => u("enabled", v)}/></div></div>
    ${dir ? html`<fieldset class="fs"><legend>${t("Where")}</legend>${inp("path", t("Folder"), { mono: true, placeholder: folder }, t("A full path. It is made when it is missing. Folders of the system and of DNS cannot be used."))}<${Check} v=${k === "folder"} set=${v => u("kind", v ? "folder" : "local")}>${t("A disk or a network share is mounted there")} <span class="faint small">${t("Nothing is written when it is not mounted.")}</span></${Check}>${k === "local" && html`<${Note} icon="triangle-alert"><p>${t("When the disk of this server fails, these backups are lost with it. Use another server too.")}</p></${Note}>`}</fieldset>`
      : html`<fieldset class="fs"><legend>${t("Where")}</legend><div class="grid2">${inp("host", t("Server"), { mono: true, placeholder: "backup.example.net" })}${inp("port", t("Port"), { mono: true, type: "number", min: 1, max: 65535 })}${k === "smb" && inp("share", t("Share"), { mono: true })}${inp("path", t("Folder"), { mono: true }, k === "smb" ? t("Inside the share, empty for its top.") : t("Made when it is missing. Without / at the beginning it is in the home folder."))}</div>
        ${ftp && html`<${Check} v=${f.passive} set=${v => u("passive", v)}>${t("Passive mode (right behind a router or a firewall)")}</${Check}>`}${k === "ftps" && html`<${Check} v=${f.implicit} set=${v => sf(o => ({ ...o, implicit: v, port: v ? 990 : 21 }))}>${t("TLS from the beginning (port 990)")}</${Check}>`}${k === "smb" && html`<${Check} v=${f.encrypt} set=${v => u("encrypt", v)}>${t("Encrypt the transfer (SMB 3)")}</${Check}>`}${k === "ftp" && html`<${Note} icon="triangle-alert"><p>${t("FTP sends your user name and password unencrypted. The backup itself is locked.")}</p></${Note}>`}</fieldset>
      <fieldset class="fs"><legend>${t("Signing in")}</legend>${ssh && html`<p class="dim small">${t("A key (below), a password, or both.")}</p>`}<div class="grid2">${inp("user", t("User"), { mono: true })}<${Field} label=${t("Password")}>${secret({ value: f.password, placeholder: f.has_password ? t("saved, empty keeps it") : t("not set"), onInput: e => u("password", e.target.value) })}</${Field}>${k === "smb" && inp("domain", t("Domain"), { mono: true }, t("Only for a Windows domain."))}</div>${f.has_password && html`<${Check} v=${f.no_password} set=${v => u("no_password", v)}>${t("Forget the saved password")}</${Check}>`}</fieldset>`}
    ${ssh && html`<fieldset class="fs"><legend>${t("SSH key")}</legend><p class="dim small">${t("Safer than a password. The private half stays on this server, the other server gets only the public one.")}</p>
      <div class="row wrap"><${Btn} cls="s" kind=${f.has_key ? "" : "primary"} disabled=${b} onClick=${async () => (!f.has_key || await confirm({ title: t("Replace the key?"), text: t("The current key stops working here. The public half of the new one has to be put on the other server."), yes: t("Make a key"), danger: true })) && doIt("key", { do: "make" })}>${t("Make a key")}</${Btn}><${Btn} cls="s" disabled=${b} onClick=${() => so({ act: "key", text: "", password: "" })}>${t("Use your own")}</${Btn}>${f.has_key && html`<${Btn} cls="s" onClick=${() => run(async () => save((await rb("keytext", { id: f.id })).text, "aerie-backup.key"))}>${t("Download")}</${Btn}>${forget("key")}`}</div>
      ${ownForm("key", t("Private key"), t("Paste a private key (OpenSSH or PEM)."), "")}
      ${f.pub && html`<p class="dim small">${t("The public half:")}</p><${Copyable} text=${f.pub}/><p class="dim small">${t("Run this on the other server as {u}:", { u: f.user || "root" })}</p><${Copyable} text=${cmd}/><details><summary class="dim small">${t("SSH certificate of the key (only when the server wants it)")}</summary><${Area} mono rows="3" aria-label=${t("SSH certificate of the key (only when the server wants it)")} placeholder="ssh-ed25519-cert-v01@openssh.com AAAA…" v=${f.ssh_cert} set=${v => u("ssh_cert", v)}/></details>`}</fieldset>
      <fieldset class="fs"><legend>${t("Key of the server")}</legend><p class="dim small">${t("The server proves itself with this key. If it ever shows another one, nothing is sent.")}</p>${f.fingerprints ? html`${f.fingerprints.map(z => html`<${Copyable} text=${z}/>`)}<div class="row"><span class="good grow">${t("server is trusted")}</span>${forget("hostkey")}</div>` : html`<p class="warn">${t("Not confirmed yet. Click Try and compare the fingerprint.")}</p>`}</fieldset>`}
    ${k === "ftps" && html`<fieldset class="fs"><legend>${t("Encryption")}</legend><${Field} label=${t("How to recognize the server")}><${Sel} v=${f.check} set=${v => u("check", v)} opts=${[["system", t("A certificate of a public authority")], ["ca", t("A certificate of my own authority")], ["pin", t("Exactly one certificate (self-signed)")], ["none", t("Do not check")]]}/></${Field}>
      ${f.check === "ca" && html`<${Field} label=${t("Certificate of the authority (PEM)")}><${Area} mono rows="4" placeholder="-----BEGIN CERTIFICATE-----" v=${f.ca} set=${v => u("ca", v)}/></${Field}>`}${f.check === "pin" && inp("pin", t("SHA-256 fingerprint"), { mono: true }, t("Try fills it in by itself."))}${f.check === "none" && html`<${Note} kind="bad"><p>${t("Anybody on the way can pretend to be the server and learn the password.")}</p></${Note}>`}</fieldset>
      <fieldset class="fs"><legend>${t("Client certificate")}</legend><p class="dim small">${t("Only when the server wants it.")}</p><div class="row wrap"><${Btn} cls="s" disabled=${b} onClick=${() => doIt("cert", { do: "make" })}>${t("Make one")}</${Btn}><${Btn} cls="s" disabled=${b} onClick=${() => so({ act: "cert", text: "", password: "" })}>${t("Use your own")}</${Btn}>${f.client_cert && html`<${Btn} cls="s" onClick=${() => save(f.client_cert, "aerie-backup.crt")}>${t("Download")}</${Btn}>${forget("cert")}`}</div>
        ${ownForm("cert", t("Certificate with its key"), t("A PEM with the certificate and its key, or a PFX file."), ".pem,.crt,.pfx,.p12")}${f.client_info && html`<p class="good">${f.client_info.subject} · ${t("valid until {d}", { d: day(f.client_info.until) })}</p>`}</fieldset>`}
  </${Layer}>`;
}
const Copyable = ({ text }) => html`<div class="copyable"><pre class="mono small">${text}</pre><${Btn} kind="quiet" cls="s sq" icon="copy" label=${t("Copy")} onClick=${() => copy(text)}/></div>`;


function There({ x, first, close, open, tryIt, take }) {
  const [l, set] = useState(first);
  const del = async i => { if (!await confirm({ title: t("Delete {x}?", { x: i.name }), text: t("It cannot be undone."), yes: t("Delete"), danger: true })) return; try { await rb("erase", { id: x.id, name: i.name }); set(o => o.filter(z => z.name !== i.name)); } catch (e) { fail(e); } };
  return html`<${Layer} title=${t("Backups at {x}", { x: x.name })} width=${980} close=${close}>${l.length ? html`<div class="tw"><table class="runs"><thead><tr><th>${t("File")}</th><th>${t("Time")}</th><th>${t("Size")}</th><th></th></tr></thead><tbody>${l.map(i => html`<tr key=${i.name}><td><span class="mono small">${i.name}</span> ${!i.own && html`<${Tag} c="warn">${t("from {x}", { x: i.host })}</${Tag}>`}</td><td class="num small nowrap">${dt(i.at)}</td><td class="num small nowrap">${size(i.size)}</td><td class="acts"><${Btn} cls="s" onClick=${() => take(i.name)}>${t("Download")}</${Btn}><${Btn} cls="s" onClick=${() => tryIt(i.name)}>${t("Try")}</${Btn}><${Btn} cls="s" onClick=${() => open(i.name)}>${t("Restore")}</${Btn}><${Btn} kind="quiet" cls="s sq" icon="trash-2" label=${`${t("Delete")}: ${i.name}`} onClick=${() => del(i)}/></td></tr>`)}</tbody></table></div>` : html`<${Empty}>${t("There are no backups.")}</${Empty}>`}</${Layer}>`;
}

/* ---- restore ---- */
function AskPassword({ error, close, done }) {
  const [p, sp] = useState("");
  return html`<${Layer} title=${t("Password of the backups")} width=${460} close=${close} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${!p} onClick=${() => done(p)}>${t("OK")}</${Btn}>`}><p class="dim">${t("This backup has another password than the one set here.")}</p><${Field} label=${t("Password")} error=${error}><input class="in" type="password" autocomplete="off" value=${p} onInput=${e => sp(e.target.value)} onKeyDown=${e => e.key === "Enter" && p && done(p)}/></${Field}></${Layer}>`;
}
function Restore({ i, before, close, task }) {
  const [p, sp] = useState({ app: true, dns: true, web: false }), [b, sb] = useState(false), parts = Object.keys(p).filter(k => p[k]), c = i.counts;
  const go = async () => {
    sb(true); try { const r = await task("restore", { staged: i.id, parts }); toast(t("The backup was restored")); if (r.parts.includes("app")) setTimeout(() => location.reload(), 1200); else { set({ rev: S.rev + 1 }); close(); } } catch (e) { sb(false); if (e.status === 401) location.reload(); else fail(e); }
  };
  const line = (k, title, text, off) => html`<${Check} v=${p[k]} set=${v => sp({ ...p, [k]: v })} disabled=${off}><b>${title}</b><br/><span class="dim small">${text}</span></${Check}>`;
  return html`<${Layer} title=${t("Restore this backup?")} width=${640} close=${() => !b && close()} foot=${html`<span class="grow"></span><${Btn} disabled=${b} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="danger" disabled=${b || !parts.length || i.newer || p.app && !i.admin} onClick=${go}>${b ? t("Working") : t("Restore")}</${Btn}>`}>
    <dl class="facts2">${[[t("Made"), `${dt(i.created)} · ${i.host}`], [t("Version"), "Aerie " + i.version], [t("Zones"), nf(c.zones)], [t("Records"), nf(c.records)], [t("Users"), nf(c.users)]].map(([k, v]) => html`<div><dt>${k}</dt><dd>${v}</dd></div>`)}</dl>
    ${i.newer && html`<${Note} kind="bad"><p>${te("the backup was made by a newer version, update this application first")}</p></${Note}>`}${!i.admin && html`<${Note} kind="bad"><p>${te("no active administrator is in the backup")}</p></${Note}>`}
    ${line("app", "Aerie", t("Users, settings, passwords, IP plan, public domains and history as they were. Nothing is written to Webglobe. Other users are signed out."))}${line("dns", t("DNS server"), t("BIND configuration, zones and keys, {n} files. BIND restarts, and if it refuses them, the current files come back.", { n: i.files.dns }))}${line("web", t("Certificate of this web"), t("Only when the server keeps its name."), !i.files.web)}
    ${!parts.length && html`<p class="bad small">${t("Choose at least one part.")}</p>`}
    <${Note}><p>${t("What is here now is saved first into {p} on the server.", { p: before })}</p>${i.files.system ? html`<p>${t("Settings of the server (network, firewall, cron) are in the backup too, {n} files. They are never put back by themselves, the guide says how to use them.", { n: i.files.system })}</p>` : null}</${Note}></${Layer}>`;
}
function Guide({ close }) {
  const s = useApi(() => rb("guide"));
  return html`<${Layer} title=${t("How to restore")} width=${860} close=${close} foot=${html`<span class="grow small dim">${t("Every backup carries it as RESTORE.md. Keep a copy together with the password.")}</span><${Btn} onClick=${close}>${t("Close")}</${Btn}><${Btn} icon="copy" disabled=${!s.data} onClick=${() => copy(s.data.text)}>${t("Copy")}</${Btn}><${Btn} kind="primary" icon="download" disabled=${!s.data} onClick=${() => save(s.data.text, "RESTORE.md")}>${t("Download")}</${Btn}>`}><${State} s=${s}>${() => html`<div class="md stack-s" lang="en">${md(s.data.text)}</div>`}</${State}></${Layer}>`;
}
const inline = s => s.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map(x => x[0] === "`" ? html`<code>${x.slice(1, -1)}</code>` : x.startsWith("**") ? html`<b>${x.slice(2, -2)}</b>` : x);
/** The small part of Markdown that the guide uses. */
function md(text) {
  return text.split(/```\n([\s\S]*?)```\n/).map((b, i) => i % 2 ? html`<${Copyable} text=${b.trim()}/>` : b.split(/\n\n+/).map(p => { p = p.trim(); if (!p) return null; const h = /^(#+) (.*)/.exec(p); return h ? h[1].length === 1 ? html`<h2>${h[2]}</h2>` : html`<h3>${h[2]}</h3>` : /^- /.test(p) ? html`<ul>${p.split("\n").map(l => html`<li>${inline(l.slice(2))}</li>`)}</ul>` : html`<p>${inline(p)}</p>`; }));
}
