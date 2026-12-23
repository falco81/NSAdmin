// English source texts are the keys. Switching the language only re-renders the page.
import { CS, CS_N } from "./cs.js";
let L = document.documentElement.lang === "cs" ? "cs" : "en";
export const lang = () => L;
export const setLang = v => { L = v === "cs" ? "cs" : "en"; document.documentElement.lang = L; };
const fill = (s, o) => o ? s.replace(/\{(\w+)\}/g, (m, k) => k in o ? o[k] : m) : s;
export const t = (s, o) => fill(L === "cs" ? CS[s] ?? s : s, o);
const EN_N = { zone: ["zone", "zones"], record: ["record", "records"], change: ["change", "changes"], file: ["file", "files"], selected: ["selected", "selected"] };
export const nf = n => new Intl.NumberFormat(L).format(n);
/** Number with the right plural form. */
export const tn = (n, w) => `${nf(n)} ${L === "cs" ? CS_N[w][n === 1 ? 0 : n > 1 && n < 5 ? 1 : 2] : EN_N[w][n === 1 ? 0 : 1]}`;
export const dt = s => new Date(s).toLocaleString(L, { day: "numeric", month: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit" });
export function ago(s, plain) {
  const d = (Date.now() - new Date(s)) / 1000; if (!isFinite(d)) return ""; const [n, u] = d < 90 ? [Math.max(1, Math.round(d)), "second"] : d < 5400 ? [Math.round(d / 60), "minute"] : d < 129600 ? [Math.round(d / 3600), "hour"] : [Math.round(d / 86400), "day"];
  return plain ? new Intl.NumberFormat(L, { style: "unit", unit: u, unitDisplay: "long" }).format(n) : new Intl.RelativeTimeFormat(L, { numeric: "auto" }).format(-n, u);
}
