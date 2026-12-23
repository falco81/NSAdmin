import { html, useState, useEffect, useRef } from "../vendor/preact-htm.js";
import { ICONS } from "./icons.js";
import { t } from "./i18n.js";
import { family } from "./rr.js";
export { html, useState, useEffect, useRef };
export { useMemo, useCallback, useLayoutEffect } from "../vendor/preact-htm.js";

export const Ico = ({ n, cls = "" }) => html`<svg class=${"ico " + cls} viewBox="0 0 24 24" aria-hidden="true" dangerouslySetInnerHTML=${{ __html: ICONS[n] || "" }}></svg>`;
export const Btn = ({ kind = "", icon, children, label, cls = "", type = "button", ...p }) =>
  html`<button type=${type} class=${`btn ${kind} ${cls}`} title=${label} aria-label=${label} ...${p}>${icon && html`<${Ico} n=${icon}/>`}${children}</button>`;
export const Type = ({ v }) => html`<span class="chip" style=${`--c:var(--f-${family(v)})`}>${v}</span>`;
export const Load = () => html`<div class="load" role="status">${t("Loading")}</div>`;
export const Empty = ({ children }) => html`<div class="empty">${children}</div>`;
export const Note = ({ kind = "", icon, children }) => html`<div class=${"note " + kind}><${Ico} n=${icon || (kind === "good" ? "circle-check" : kind === "bad" ? "circle-alert" : "info")}/><div class="grow stack-s">${children}</div></div>`;

let uid = 0;
export function Field({ label, hint, error, children, cls = "" }) {
  const [id] = useState(() => "f" + ++uid); const ch = [children].flat().filter(Boolean)[0];
  if (ch && ch.props) { ch.props.id = id; if (error) ch.props["aria-invalid"] = "true"; ch.props["aria-describedby"] = hint || error ? id + "h" : undefined; }
  return html`<div class=${"field " + cls}><label for=${id}>${label}</label>${children}${error ? html`<div class="err" id=${id + "h"}>${error}</div>` : hint ? html`<div class="hint" id=${id + "h"}>${hint}</div>` : null}</div>`;
}
export const In = ({ v, set, mono, ...p }) => html`<input class=${"in" + (mono ? " mono" : "")} value=${v ?? ""} onInput=${e => set(e.target.value)} spellcheck="false" autocomplete="off" autocapitalize="off" data-1p-ignore data-lpignore="true" data-bwignore ...${p}/>`;
export const Area = ({ v, set, mono, ...p }) => html`<textarea class=${"in" + (mono ? " mono" : "")} value=${v ?? ""} onInput=${e => set(e.target.value)} spellcheck="false" ...${p}></textarea>`;
export const Sel = ({ v, set, opts, ...p }) => html`<select class="in" value=${String(v ?? "")} onChange=${e => set(e.target.value)} ...${p}>${opts.map(o => { const [k, l] = Array.isArray(o) ? o : [o, o]; return html`<option value=${String(k)} selected=${String(k) === String(v ?? "")}>${l}</option>`; })}</select>`;
export const Check = ({ v, set, children, ...p }) => html`<label class="check"><input type="checkbox" checked=${!!v} onChange=${e => set(e.target.checked)} ...${p}/><span>${children}</span></label>`;
export const Seg = ({ v, set, opts, label }) => html`<div class="seg" role="group" aria-label=${label}>${opts.map(([k, l]) => html`<button type="button" aria-pressed=${String(v === k)} onClick=${() => set(k)}>${l}</button>`)}</div>`;
export const Tabs = ({ v, set, tabs }) => html`<div class="tabs" role="tablist">${tabs.filter(Boolean).map(([k, l]) => html`<button type="button" role="tab" aria-selected=${String(v === k)} onClick=${() => set(k)}>${l}</button>`)}</div>`;

function useTrap(close) {
  const ref = useRef();
  useEffect(() => {
    const prev = document.activeElement, el = ref.current;
    const f = () => [...el.querySelectorAll('button,input,select,textarea,a[href],[tabindex="0"]')].filter(x => !x.disabled && x.offsetParent);
    (el.querySelector("[data-focus]") || f().find(x => x.matches("input,select,textarea")) || f()[0])?.focus();
    const k = e => {
      if (el !== [...document.querySelectorAll("[data-layer]")].pop()) return;
      if (e.key === "Escape") { e.stopPropagation(); close(); }
      if (e.key === "Tab") { const l = f(); if (!l.length) return; if (e.shiftKey && document.activeElement === l[0]) { e.preventDefault(); l[l.length - 1].focus(); } else if (!e.shiftKey && document.activeElement === l[l.length - 1]) { e.preventDefault(); l[0].focus(); } }
    };
    document.addEventListener("keydown", k); return () => { document.removeEventListener("keydown", k); prev?.focus?.(); };
  }, []);
  return ref;
}
export function Layer({ kind = "modal", title, close, children, foot, width, cls = "" }) {
  const ref = useTrap(close);
  return html`<div class="veil" onMouseDown=${e => { if (e.target === e.currentTarget && kind !== "drawer") close(); }}><div ref=${ref} data-layer class=${kind + " " + cls} role="dialog" aria-modal="true" aria-label=${title} style=${width ? `--w:${width}px` : ""}>
    ${title && html`<div class="oh"><h2>${title}</h2><${Btn} kind="quiet" cls="sq" icon="x" label=${t("Close")} onClick=${close}/></div>`}
    ${title ? html`<div class="ob">${children}</div>` : children}${foot && html`<div class="of">${foot}</div>`}</div></div>`;
}

// ------------------------------------------------------------------ toasts and dialogs
let push = () => { }, ask = () => { };
export const toast = (text, kind = "good") => push({ text, kind, id: ++uid });
export const fail = e => toast(e?.message || String(e), "bad");
export function Toasts() {
  const [l, set] = useState([]);
  push = x => { set(o => [...o.slice(-3), x]); if (x.kind !== "bad") setTimeout(() => set(o => o.filter(y => y.id !== x.id)), 4000); };
  return html`<div class="toasts" role="status" aria-live="polite">${l.map(x => html`<div key=${x.id} class=${"toast " + x.kind}><${Ico} n=${x.kind === "bad" ? "circle-alert" : "circle-check"}/><div class="grow">${x.text}</div><${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Close")} onClick=${() => set(o => o.filter(y => y.id !== x.id))}/></div>`)}</div>`;
}
/** confirm({title, text, yes, danger}) resolves to true or false */
export const confirm = o => new Promise(r => ask({ ...o, r }));
export function Confirm() {
  const [o, set] = useState(null); ask = set; if (!o) return null;
  const done = v => { set(null); o.r(v); };
  return html`<${Layer} title=${o.title} width=${470} close=${() => done(false)} foot=${html`<span class="grow"></span><${Btn} onClick=${() => done(false)}>${t("Cancel")}</${Btn}><${Btn} kind=${o.danger ? "danger" : "primary"} data-focus onClick=${() => done(true)}>${o.yes}</${Btn}>`}><p class="dim">${o.text}</p></${Layer}>`;
}
export const Diff = ({ text }) => html`<div class="diff" tabindex="0">${(text || "").replace(/\n$/, "").split("\n").map(l => html`<div class=${l[0] === "+" ? "a" : l[0] === "-" ? "r" : l[0] === "@" ? "h" : ""}>${/^[+-]/.test(l) ? html`<i>${l[0]}</i>` : null}${(l[0] === "@" ? l : l.slice(1)) || " "}</div>`)}</div>`;
export function Code({ v, set, readonly }) {
  const n = (v || "").split("\n").length;
  return html`<div class="code"><pre aria-hidden="true">${Array.from({ length: n }, (_, i) => i + 1).join("\n")}</pre><textarea aria-label=${t("File content")} rows=${n} readonly=${readonly} spellcheck="false" autocapitalize="off" value=${v} onInput=${e => set(e.target.value)} onKeyDown=${e => {
    if (e.key === "Tab" && !e.shiftKey && !readonly && !e.altKey) { e.preventDefault(); const a = e.target; a.setRangeText("\t", a.selectionStart, a.selectionEnd, "end"); set(a.value); }
  }}></textarea></div>`;
}
/** Editable list of addresses, networks or names. */
export function Chips({ v, set, suggest = [], label }) {
  const [x, setX] = useState(""); const [id] = useState(() => "dl" + ++uid);
  const add = s => { const p = s.split(/[\s;,]+/).filter(Boolean); if (p.length) set([...v, ...p.filter(y => !v.includes(y))]); setX(""); };
  return html`<div class="chips">${v.map((c, i) => html`<span key=${c}>${c}<button type="button" aria-label=${t("Remove {x}", { x: c })} onClick=${() => set(v.filter((_, k) => k !== i))}>×</button></span>`)}
    <input list=${id} aria-label=${label} value=${x} placeholder=${v.length ? "" : t("Address, network or list")} onInput=${e => { const s = e.target.value; /[\s;,]$/.test(s) ? add(s) : setX(s); }} onBlur=${() => add(x)}
      onKeyDown=${e => { if (e.key === "Enter") { e.preventDefault(); add(x); } if (e.key === "Backspace" && !x && v.length) set(v.slice(0, -1)); }}/><datalist id=${id}>${suggest.filter(s => !v.includes(s)).map(s => html`<option value=${s}/>`)}</datalist></div>`;
}
export const copy = async s => { try { await navigator.clipboard.writeText(s); toast(t("Copied")); } catch { fail(t("The browser did not allow copying")); } };
export function useApi(fn, deps = []) {
  const [s, set] = useState({ data: null, error: null, loading: true }); const run = useRef(0);
  const load = () => { const k = ++run.current; set(o => ({ ...o, loading: true })); return fn().then(data => k === run.current && set({ data, error: null, loading: false }), error => k === run.current && set({ data: null, error, loading: false })); };
  useEffect(() => { load(); }, deps); return { ...s, reload: load, set: d => set(o => ({ ...o, data: d })) };
}
export const State = ({ s, children }) => s.error ? html`<${Note} kind="bad"><p>${s.error.message}</p><div><${Btn} cls="s" icon="refresh-cw" onClick=${s.reload}>${t("Try again")}</${Btn}></div></${Note}>` : !s.data ? html`<${Load}/>` : children();
export function download(url) { const a = document.createElement("a"); a.href = url; a.download = ""; a.click(); }
export function pickFile(accept, cb) { const i = document.createElement("input"); i.type = "file"; i.accept = accept; i.onchange = () => i.files[0] && cb(i.files[0]); i.click(); }
