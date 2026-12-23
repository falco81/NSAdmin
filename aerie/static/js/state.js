// API access, navigation and the draft of unpublished record changes.
import { t } from "./i18n.js";
const subs = new Set();
export const S = { me: null, draft: load(), drift: [], problems: [], dhcp: null, used: {}, zones: [], editor: null, host: null, review: null, palette: false, rev: 0, menu: false };
/** Opens everything about one address; `name` is offered when it has none yet. */
export const openHost = (ip, name = "") => set({ host: { ip, name, k: Date.now() } });
export const notify = () => subs.forEach(f => f());
export const subscribe = f => (subs.add(f), () => subs.delete(f));
export const set = o => { Object.assign(S, o); notify(); };
function load() { try { return JSON.parse(sessionStorage.draft || "{}"); } catch { return {}; } }

export class ApiError extends Error { constructor(m, status, body) { super(m); this.status = status; this.body = body; } }
export async function api(path, body, raw) {
  let r;
  try { r = await fetch("/api" + path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Aerie": "1" }, body: JSON.stringify(body) }); }
  catch { throw new ApiError(t("The server is not reachable. Check the connection and try again."), 0, {}); }
  if (r.ok) return raw ? r : r.json();
  let b = {}; try { b = await r.json(); } catch { b = { error: t("The server returned an error ({n}).", { n: r.status }) }; }
  if (r.status === 401 && S.me && path !== "/login") set({ me: null });
  if (b.code === "drift") { checkDrift(); throw new ApiError(t("The files were edited on the server in the meantime. Load those changes first, your draft stays here."), 409, b); }
  throw new ApiError(translateError(b.error || ""), r.status, b);
}
const ROUTER = ["For the REST connection add rest-api to the policy and use www-ssl instead of api-ssl.", "enter the password", "enter the user name", "test the connection and confirm the certificate first", "wrong name or password, or the account is not allowed to use the API", "wrong name or password, or the account is not allowed to use the REST API", "the router did not answer in time, check its firewall", "the certificate of the router has changed", "TLS failed: the service on the router probably has no certificate assigned", "the stored password cannot be read, enter it again", "the router closed the connection"];
const ERR = ["the signature does not match the key of this application, nothing was installed. If the release keys were replaced, upgrade once from the command line.", "this address does not contain a list of versions", "the package is damaged", "the package is too large", "the package contains a different version", "enter a full address that starts with https://", "the update server sent too much data", "this version is not available", "the package does not match the list of versions, try again in a few minutes", "only a newer version can be installed", "an update is already running",
  "a scan is already running", "choose how often to scan", "this network cannot be scanned", "ping is not allowed on this server", "enter one address", "unknown record type", "the log can be kept 1 to 90 days, summaries 1 to 1100 days", "backup not found", "enter a valid time", "the number of copies must be between 0 and 366", "keep at least one copy", "there are no files to back up", "enter whole numbers", "wrong name or password", "too many attempts, try again in 15 minutes", "the password must have at least 10 characters", "the current password is wrong", "this name is already taken",
  "at least one active administrator must remain", "use 2 to 64 letters, digits, dots or dashes for the name", "your account does not allow this", "only an administrator can change the server configuration",
  "the SOA record cannot be deleted", "enter exactly one statement", "the statement is empty", "invalid e-mail address", "no SSH host key found", "invalid host name", "this is not a backup archive", "record value is empty"];
const translateError = m => ERR.includes(m) || ROUTER.includes(m) ? t(m[0].toUpperCase() + m.slice(1)) : m.replace(/^the update server is not reachable/, t("The update server is not reachable")).replace(/^the update server answered with code (\d+)$/, (_, n) => t("The update server answered with code {n}. Check the update address.", { n })).replace(/^validation failed, nothing was changed/, t("BIND refused the change, nothing was modified:"));

export async function checkDrift() { try { const d = await api("/drift"); set({ drift: d.drift, problems: d.problems }); } catch { /* shown elsewhere */ } }
export async function loadDhcp() { try { set({ dhcp: await api("/dhcp") }); } catch { /* the page shows its own state */ } }
export async function refresh() { const [z, u] = await Promise.all([api("/zones"), api("/types")]); set({ zones: z.zones, used: u, rev: S.rev + 1 }); checkDrift(); loadDhcp(); }
export const can = r => ({ viewer: 0, editor: 1, admin: 2 })[S.me?.role] >= ({ viewer: 0, editor: 1, admin: 2 })[r];

// ---------------------------------------------------------------- navigation
export const loc = () => { const u = new URL(location.href); return { p: u.pathname.split("/").filter(Boolean), q: Object.fromEntries(u.searchParams) }; };
export const go = (url, replace) => { history[replace ? "replaceState" : "pushState"]({}, "", url); if (!replace) scrollTo(0, 0); set({ menu: false }); };
addEventListener("popstate", notify);
document.addEventListener("click", e => { const a = e.target.closest("a[href^='/']"); if (!a || a.target || a.hasAttribute("download") || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return; e.preventDefault(); go(a.getAttribute("href")); });

// --------------------------------------------------------------------- draft
let key = 1;
const save = () => { for (const k in S.draft) if (!S.draft[k].length) delete S.draft[k]; try { sessionStorage.draft = JSON.stringify(S.draft); } catch { /* private mode */ } S.draft = { ...S.draft }; notify(); };
export const ops = zid => S.draft[zid] || [];
export const draftCount = () => Object.values(S.draft).reduce((n, l) => n + l.length, 0);
/** Merges an operation into the draft: editing an added record changes the addition, and so on. */
export function stage(zid, op) {
  const l = (S.draft[zid] || []).slice();
  if (op.op === "add") l.push({ ...op, key: "n" + Date.now().toString(36) + key++ });
  else {
    const i = l.findIndex(o => op.key ? o.key === op.key : o.id === op.id);
    if (op.key) { if (op.op === "delete") l.splice(i, 1); else l[i] = { ...l[i], ...op, op: "add" }; }
    else if (i < 0) l.push(op);
    else l[i] = op.op === "delete" ? op : { ...l[i], ...op, op: "update" };
  }
  S.draft[zid] = l; save();
}
export function unstage(zid, o) { S.draft[zid] = (S.draft[zid] || []).filter(x => o.key ? x.key !== o.key : x.id !== o.id); save(); }
export function clearDraft(zid) { if (zid) delete S.draft[zid]; else S.draft = {}; save(); }
export const draftRequest = () => ({ zones: Object.fromEntries(Object.entries(S.draft).map(([k, l]) => [k, { ops: l.map(({ key, ...o }) => o) }])) });
export const zoneOf = fqdn => { fqdn = fqdn.toLowerCase().replace(/\.$/, ""); return S.zones.filter(z => z.type === "master" && !z.builtin && (fqdn === z.name || fqdn.endsWith("." + z.name))).sort((a, b) => b.name.length - a.name.length)[0]; };
export const relName = (fqdn, zone) => { const f = fqdn.replace(/\.$/, ""); return f.toLowerCase() === zone.toLowerCase() ? "@" : f.toLowerCase().endsWith("." + zone.toLowerCase()) ? f.slice(0, -zone.length - 1) : f + "."; };
