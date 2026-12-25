// Settings, Updates: looks for new signed versions and installs them while the page waits.
import { html, useState, useEffect, useRef, Ico, Btn, Field, In, Sel, Check, Layer, Note, State, useApi, toast, fail, confirm } from "./ui.js";
import { t, lang, dt, nf } from "./i18n.js";
import { S, api, set, draftCount, translateError } from "./state.js";

export function Update() {
  const s = useApi(() => api("/update")), [b, sb] = useState(false), [url, su] = useState(null), [job, sj] = useState(null), [plan, sp] = useState(false), alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const wait = version => { // both services restart, so failed requests are expected here
    sj({ version }); const from = Date.now();
    const ask = async () => {
      if (!alive.current) return;
      try {
        const d = await api("/update"), st = d.status;
        if (d.version === version && st.state !== "running") { sj({ version, done: true }); if (!draftCount()) setTimeout(() => location.reload(), 1500); return; }
        if (st.state === "failed") { sj(null); s.set(d); return; }
      } catch (e) { if (e.status === 401) return; }
      if (Date.now() - from > 20 * 60e3) { sj({ version, slow: true }); return; }
      setTimeout(ask, 2000);
    };
    setTimeout(ask, 1500);
  };
  useEffect(() => { if (s.data) { const v = s.data.versions[0]?.version || ""; if (v !== S.me.update) { S.me.update = v; set({}); } } }, [s.data]);
  useEffect(() => { if (s.data?.status.state === "running" && !job) wait(s.data.status.version); }, [s.data]);
  const check = async () => { sb(true); try { const r = await api("/update/check", {}); if (!r.found) toast(t("You have the newest version.")); await s.reload(); } catch (e) { fail(e); } if (alive.current) sb(false); };
  const install = async v => {
    if (!await confirm({ title: t("Install version {v}?", { v }), text: t("The web will be unavailable for a moment. DNS keeps running. If the new version does not start, the current one comes back."), yes: t("Install") })) return;
    sb(true); try { await api("/update/install", { version: v }); wait(v); } catch (e) { fail(e); } sb(false);
  };
  const saved = () => { su(null); s.reload(); };
  if (job) return html`<${Note} kind=${job.done ? "good" : ""} icon=${job.done ? "circle-check" : "refresh-cw"}><p role="status">${job.done ? t("Version {v} is installed.", { v: job.version }) : job.slow ? t("The update takes too long. Look at journalctl -u aerie-update on the server.") : t("Installing version {v}. Leave this page open, it reloads by itself.", { v: job.version })}</p>${job.done && draftCount() ? html`<p class="dim small">${t("Unpublished changes stay in the draft after the page is loaded again.")}</p>` : null}${(job.done || job.slow) && html`<div><${Btn} cls="s" icon="refresh-cw" onClick=${() => location.reload()}>${t("Reload the page")}</${Btn}></div>`}</${Note}>`;
  return html`<${State} s=${s}>${() => { const { version, url: u, default_url, at, versions, status: st, auto } = s.data; return html`
    ${st.state === "failed" && st.version !== version && html`<${Note} kind="bad"><p>${t("The update to version {v} failed.", { v: st.version })} ${st.restored === false ? t("The previous version could not be put back, run install.sh --upgrade on the server.") : t("Version {v} keeps running.", { v: version })}</p><pre class="mono small" style="white-space:pre-wrap;overflow-wrap:anywhere;margin:0">${st.error}</pre></${Note}>`}
    <div class="panel"><div class="ph"><h2>${t("Updates")}</h2><${Btn} cls="s" icon="refresh-cw" disabled=${b} onClick=${check}>${b ? t("Working") : t("Check for updates")}</${Btn}></div>
      <div class="pb stack-s"><p>${t("Installed version: {v}", { v: version })}</p><p class="dim small">${at ? t("Last checked {d}.", { d: dt(at * 1000) }) : t("Not checked yet.")} ${at && !versions.length ? t("You have the newest version.") : ""}</p></div>
      <div class="item"><${Ico} n="clock"/><div class="grow"><b>${t("Regular check")}</b><p class="dim small">${!auto.enabled ? t("Turned off. New versions are looked for only when you ask.") : auto.weekday < 0 ? t("Every day at {t}.", { t: auto.time }) : t("Every week, {d} at {t}.", { d: DAYS()[auto.weekday], t: auto.time })} ${auto.enabled ? t("Next: {d}.", { d: dt(auto.next) }) : ""}</p>${auto.error && html`<p class="bad small">${t("The last check failed: {e}", { e: translateError(auto.error) })}</p>`}</div><${Btn} cls="s" icon="pencil" onClick=${() => sp(true)}>${t("Set up")}</${Btn}></div>
      ${versions.map((v, i) => html`<div class="item" key=${v.version}><${Ico} n="download"/><div class="grow stack-s"><p><b>${t("Version {v}", { v: v.version })}</b> <span class="dim small">${v.released && new Date(v.released + "T12:00").toLocaleDateString(lang())}, ${nf(Math.ceil(v.size / 1024))} kB</span></p><ul class="small" style="margin:0;padding-left:1.2rem">${(v.notes[lang()] || v.notes.en || []).map(x => html`<li>${x}</li>`)}</ul></div><${Btn} cls="s" kind=${i ? "" : "primary"} disabled=${b} onClick=${() => install(v.version)}>${t("Install")}</${Btn}></div>`)}</div>
    <div class="panel"><div class="item"><${Ico} n="globe"/><div class="grow"><b>${t("Update address")}</b><p class="mono small dim" style="overflow-wrap:anywhere">${u}</p></div>${u !== default_url && html`<span class="tag">${t("changed")}</span>`}<${Btn} cls="s" icon="pencil" onClick=${() => su(u)}>${t("Change")}</${Btn}></div>
      <div class="item"><${Ico} n="shield"/><div class="grow"><p class="dim small">${t("Every package is signed. The server installs it only when the signature matches the key that came with this application, whatever the address is.")}</p></div></div></div>
    ${plan && html`<${Plan} c=${auto} close=${() => sp(false)} done=${() => { sp(false); s.reload(); }}/>`}
    ${url !== null && html`<${UrlForm} url=${url} def=${default_url} close=${() => su(null)} done=${saved}/>`}`; }}</${State}>`;
}
const DAYS = () => [...Array(7)].map((_, i) => new Date(2024, 0, 1 + i).toLocaleDateString(lang(), { weekday: "long" }));
function Plan({ c, close, done }) {
  const [f, sf] = useState({ enabled: c.enabled, weekday: c.weekday, time: c.time });
  const save = async () => { try { await api("/update/schedule", f); toast(t("Saved")); done(); } catch (e) { fail(e); } };
  return html`<${Layer} title=${t("Regular check")} width=${520} close=${close} foot=${html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" onClick=${save}>${t("Save")}</${Btn}>`}>
    <${Check} v=${f.enabled} set=${v => sf({ ...f, enabled: v })}>${t("Look for new versions regularly")}</${Check}>
    <div class="grid2"><${Field} label=${t("How often")}><${Sel} disabled=${!f.enabled} v=${f.weekday} set=${v => sf({ ...f, weekday: +v })} opts=${[[-1, t("every day")], ...DAYS().map((n, i) => [i, n])]}/></${Field}><${Field} label=${t("Time")}><${In} type="time" disabled=${!f.enabled} v=${f.time} set=${v => sf({ ...f, time: v })}/></${Field}></div>
    <p class="dim small">${t("Nothing is installed by itself. A new version appears as a number in the menu next to Settings.")}</p></${Layer}>`;
}
function UrlForm({ url, def, close, done }) {
  const [v, sv] = useState(url), [err, se] = useState("");
  const save = async () => { try { await api("/update", { url: v }); toast(t("Saved")); done(); } catch (e) { se(e.message); } };
  return html`<${Layer} title=${t("Update address")} width=${640} close=${close} foot=${html`<${Btn} disabled=${v === def} onClick=${() => sv(def)}>${t("Default address")}</${Btn}><span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${!v.trim()} onClick=${save}>${t("Save")}</${Btn}>`}>
    <${Field} label=${t("Address of the folder with releases")} error=${err} hint=${t("The folder that contains index.json and the signed packages.")}><${In} mono v=${v} set=${sv} inputmode="url"/></${Field}></${Layer}>`;
}
