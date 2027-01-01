import { html, useState, useEffect, useLayoutEffect, useRef } from "../vendor/preact-htm.js";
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
/** A menu; a long one can be searched. */
export const Sel = ({ v, set, opts, ...p }) => opts.length > 10 ? html`<${Pick} strict v=${v} set=${x => set(String(x))} opts=${opts.map(o => Array.isArray(o) ? { v: o[0], l: o[1] } : { v: o })} ...${p}/>` : html`<select class="in" value=${String(v ?? "")} onChange=${e => set(e.target.value)} ...${p}>${opts.map(o => { const [k, l] = Array.isArray(o) ? o : [o, o]; return html`<option value=${String(k)} selected=${String(k) === String(v ?? "")}>${l}</option>`; })}</select>`;
/** A field with a list that typing filters. opts: {v, l label, s small text, g group, c colour}. With `strict` the typed text only searches, a value is always chosen from the list;
 *  `make(text)` may offer one more option for a new value. Otherwise the typed text is the value and the list only helps. `pick(option)` hears about a choice from the list. */
export function Pick({ v, set, opts, strict, make, pick, find, mono, placeholder, id, none, ...p }) {
  const [open, so] = useState(false), [x, sx] = useState(null), [at, sa] = useState(-1), [box, sb] = useState(null), ref = useRef(), list = useRef(), [lid] = useState(() => "pk" + ++uid);
  const cur = opts.find(o => String(o.v) === String(v ?? "")), plain = s => String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase(), q = plain((x ?? "").trim()), words = q.split(/\s+/).filter(Boolean), all = opts.filter(o => words.every(w => plain(`${o.l ?? o.v} ${o.s || ""}`).includes(w)));
  const extra = make?.((x ?? "").trim()), shown = [...all.slice(0, 60), ...(extra ? [{ ...extra, g: "" }] : [])], see = open && (shown.length > 0 || strict && !!q);
  const place = () => { const r = ref.current?.getBoundingClientRect(); if (!r) return; const below = innerHeight - r.bottom - 12, up = below < 220 && r.top > below; sb({ left: r.left, width: r.width, max: Math.min(320, Math.max(120, up ? r.top - 12 : below)), ...(up ? { bottom: innerHeight - r.top + 4 } : { top: r.bottom + 4 }) }); };
  useLayoutEffect(() => { if (!see) return; place(); const f = e => { if (!list.current?.contains(e.target)) place(); }; addEventListener("scroll", f, true); addEventListener("resize", f); return () => { removeEventListener("scroll", f, true); removeEventListener("resize", f); }; }, [see]);
  useEffect(() => { if (see && at >= 0) list.current?.querySelector("[aria-selected=true]")?.scrollIntoView({ block: "nearest" }); }, [at, see]);
  const shut = () => { so(false); sx(null); sa(-1); }, take = o => { set(o.v, o); pick?.(o); shut(); };
  const show = () => { so(true); sa(strict ? shown.findIndex(o => o === cur) : -1); };
  const key = e => {
    if (strict && !open && !e.ctrlKey && !e.metaKey && !e.altKey && (e.key.length === 1 || e.key === "Backspace" || e.key === "Delete")) { e.preventDefault(); show(); if (e.key.length === 1 && e.key !== " ") { sx(e.key); sa(0); } return; }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); if (!open) return show(); const n = shown.length, d = e.key === "ArrowDown" ? 1 : -1; n && sa(i => i < 0 ? d > 0 ? 0 : n - 1 : (i + d + n) % n); }
    else if (e.key === "Enter" && see) { const o = shown[at] || strict && q && shown[0]; if (o) { e.preventDefault(); take(o); } else shut(); }
    else if (e.key === "Escape" && see) { e.preventDefault(); e.stopPropagation(); shut(); }
  };
  const leave = () => { if (strict) { const o = x && (all.find(o => plain(o.v) === q) || !all.length && extra); if (o) return take(o); } else { const s = String(v ?? "").trim(), o = s && opts.find(o => String(o.v) !== s && String(o.v).toLowerCase() === s.toLowerCase()); if (o) set(o.v, o); } shut(); };
  return html`<div class="combo"><input ref=${ref} id=${id} class=${"in" + (mono ? " mono" : "")} role="combobox" aria-expanded=${String(see)} aria-controls=${lid} aria-autocomplete="list" aria-activedescendant=${see && at >= 0 ? lid + at : undefined} value=${strict ? open ? x ?? "" : cur ? cur.t ?? cur.l ?? cur.v : v ?? "" : v ?? ""} placeholder=${strict && open ? t("Type to search") : placeholder} autocomplete="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true" data-bwignore
      onClick=${() => !open && show()} onInput=${e => { const s = e.target.value; sx(s); so(true); sa(strict && s.trim() ? 0 : -1); if (!strict) set(s); find?.(s); }} onKeyDown=${key} onBlur=${leave} ...${p}/><button type="button" tabindex="-1" class="combo-b" aria-hidden="true" disabled=${p.disabled} onMouseDown=${e => { e.preventDefault(); if (open) return shut(); ref.current.focus(); show(); }}><${Ico} n=${strict && open ? "search" : "chevron-down"}/></button>
    ${see && box && html`<div ref=${list} id=${lid} class="combo-l" role="listbox" style=${{ left: box.left + "px", width: box.width + "px", maxHeight: box.max + "px", top: box.top ? box.top + "px" : "auto", bottom: box.bottom ? box.bottom + "px" : "auto" }} onMouseDown=${e => e.preventDefault()}>${shown.map((o, i) => html`${o.g && o.g !== shown[i - 1]?.g ? html`<div class="combo-g">${o.g}</div>` : null}<div id=${lid + i} role="option" key=${o.v + "|" + i} class=${"combo-o" + (o === cur ? " cur" : "") + (o.isNew ? " new" : "")} aria-selected=${String(i === at)} onMouseMove=${() => at !== i && sa(i)} onClick=${() => take(o)}>${o.isNew ? html`<${Ico} n="plus"/>` : o.c ? html`<i class="sw" style=${o.c}></i>` : null}<b class=${mono ? "mono" : ""}>${o.l ?? o.v}</b>${o.s && html`<span class="cut">${o.s}</span>`}${o === cur && html`<${Ico} n="check"/>`}</div>`)}${!shown.length ? html`<p class="combo-n">${none || t("Nothing matches.")}</p>` : all.length > 60 ? html`<p class="combo-n">${t("{n} more, type to narrow the list", { n: all.length - 60 })}</p>` : null}</div>`}</div>`;
}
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
export const toast = (text, kind = "good", act) => push({ text, kind, act, id: ++uid });
export const fail = e => toast(e?.message || String(e), "bad");
/** One message. The bar shows the time that is left; the pointer or the keyboard focus over it stops both. */
function Toast({ x, drop }) {
  const [held, hold] = useState(false), left = useRef(x.ms);
  useEffect(() => { if (held) return; const from = Date.now(), h = setTimeout(drop, left.current); return () => { clearTimeout(h); left.current = Math.max(600, left.current - (Date.now() - from)); }; }, [held]);
  return html`<div class=${"toast " + x.kind + (held ? " held" : "")} onMouseEnter=${() => hold(true)} onMouseLeave=${() => hold(false)} onFocusIn=${() => hold(true)} onFocusOut=${() => hold(false)}><${Ico} n=${x.kind === "bad" ? "circle-alert" : "circle-check"}/><div class="grow ttext">${x.text}</div>${x.act && html`<${Btn} cls="s" icon="undo-2" onClick=${() => { drop(); x.act.run(); }}>${x.act.label}</${Btn}>`}<${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Close")} onClick=${drop}/><i class="tbar" aria-hidden="true" style=${`--ms:${x.ms}ms`}></i></div>`;
}
export function Toasts() {
  const [l, set] = useState([]);
  push = x => set(o => [...o.slice(-3), { ...x, ms: x.kind === "bad" ? 20000 : x.act ? 12000 : 5000 }]);
  return html`<div class="toasts" role="status" aria-live="polite">${l.map(x => html`<${Toast} key=${x.id} x=${x} drop=${() => set(o => o.filter(y => y.id !== x.id))}/>`)}</div>`;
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
  return html`<div class="code"><pre aria-hidden="true">${(v || "").split("\n").map(l => html`<span>${l || " "}</span>`)}</pre><textarea aria-label=${t("File content")} readonly=${readonly} spellcheck="false" autocapitalize="off" value=${v} onInput=${e => set(e.target.value)} onKeyDown=${e => {
    if (e.key === "Tab" && !e.shiftKey && !readonly && !e.altKey) { e.preventDefault(); const a = e.target; a.setRangeText("\t", a.selectionStart, a.selectionEnd, "end"); set(a.value); }
  }}></textarea></div>`;
}
/** Editable list of addresses, networks or names. */
export function Chips({ v, set, suggest = [], label, ph }) {
  const [x, setX] = useState(""); const [id] = useState(() => "dl" + ++uid);
  const add = s => { const p = s.split(/[\s;,]+/).filter(Boolean); if (p.length) set([...v, ...p.filter(y => !v.includes(y))]); setX(""); };
  return html`<div class="chips">${v.map((c, i) => html`<span key=${c}>${c}<button type="button" aria-label=${t("Remove {x}", { x: c })} onClick=${() => set(v.filter((_, k) => k !== i))}>×</button></span>`)}
    <input list=${id} aria-label=${label} value=${x} placeholder=${v.length ? "" : ph ?? t("Address, network or list")} onInput=${e => { const s = e.target.value; /[\s;,]$/.test(s) ? add(s) : setX(s); }} onBlur=${() => add(x)}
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
