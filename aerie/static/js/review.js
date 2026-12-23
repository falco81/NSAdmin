// Review of changes before publishing, used for records, configuration and restores.
import { html, useState, useEffect, Ico, Btn, Layer, Diff, Load, Note, Field, In, toast } from "./ui.js";
import { t } from "./i18n.js";
import { api, set } from "./state.js";
/** openReview({request, url, done, title}) shows the exact file changes and publishes them. */
export const openReview = o => set({ review: { url: "/publish", ...o, k: Date.now() } });
export function Review({ o, close }) {
  const [p, sp] = useState(null), [err, se] = useState(""), [msg, sm] = useState(""), [busy, sb] = useState(false);
  useEffect(() => { (o.url === "/publish" ? api("/preview", o.request) : api(o.url, { ...o.request, preview: true })).then(sp, e => se(e.message)); }, []);
  const run = async () => {
    sb(true); se("");
    try { const r = await api(o.url, { ...o.request, message: msg || o.request.message, preview: false }); close(); o.done?.(r); r.reload?.ok === false ? toast(t("Files were saved, but BIND did not reload them:") + "\n" + r.reload.output, "bad") : toast(t("Published. BIND is using the new data.")); }
    catch (e) { se(e.message); sb(false); }
  };
  const nothing = p && !p.files.length && !p.delete?.length, bad = p?.checks.filter(c => !c.ok) || [], warn = p?.checks.filter(c => c.ok && c.lines.some(l => !/deprecated|newline/.test(l))) || [];
  return html`<${Layer} title=${o.title || t("Review changes")} width=${920} close=${close} foot=${html`<div class="grow"><${In} v=${msg} set=${sm} placeholder=${t("Note for the history (optional)")} aria-label=${t("Note for the history (optional)")} maxlength="300"/></div><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${!p || busy || nothing || bad.length} onClick=${run}>${busy ? t("Publishing") : t("Publish")}</${Btn}>`}>
    ${err && html`<${Note} kind="bad"><p style="white-space:pre-wrap">${err}</p></${Note}>`}
    ${!p ? !err && html`<${Load}/>` : html`${nothing && html`<${Note}><p>${t("There is no difference to publish.")}</p></${Note}>`}
      ${bad.map(c => html`<${Note} kind="bad"><p><b>${t("BIND would refuse {x}", { x: c.name })}</b></p><pre class="small" style="white-space:pre-wrap">${c.lines.join("\n")}</pre></${Note}>`)}
      ${warn.map(c => html`<${Note}><p><b>${c.name}</b></p><pre class="small" style="white-space:pre-wrap">${c.lines.join("\n")}</pre></${Note}>`)}
      ${!bad.length && !nothing && html`<${Note} kind="good"><p>${t("BIND accepts these changes. This is exactly what will be written:")}</p></${Note}>`}
      ${p.files.map(f => html`<div class="stack-s" key=${f.path}><div class="row"><${Ico} n="file-text"/><b class="mono">${f.path}</b>${f.new && html`<span class="tag">${t("new file")}</span>`}</div><${Diff} text=${f.diff}/></div>`)}
      ${(p.delete || []).map(f => html`<div class="row bad"><${Ico} n="trash-2"/><span>${t("Deletes the file {f}", { f })}</span></div>`)}
      ${p.skipped?.length ? html`<p class="dim small">${t("Not restored, because these files are not managed: {l}", { l: p.skipped.join(", ") })}</p>` : null}`}</${Layer}>`;
}
