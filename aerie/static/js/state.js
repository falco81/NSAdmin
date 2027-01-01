// API access, navigation and the draft of unpublished record changes.
import { t } from "./i18n.js";
import { toast } from "./ui.js";
const subs = new Set();
export const S = { me: null, draft: load(), olds: {}, drift: [], refused: [], raise: [], confNewer: false, problems: [], dhcp: null, used: {}, zones: [], editor: null, host: null, review: null, undo: null, push: null, cloud: { connected: false, zones: [] }, palette: false, rev: 0, menu: false };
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
  "a scan is already running", "choose how often to scan", "choose how long to remember devices", "no scan remembers this address", "this address is in use or the router knows it", "this network cannot be scanned", "ping is not allowed on this server", "enter one address", "unknown record type", "the log can be kept 1 to 90 days, summaries 1 to 1100 days", "backup not found", "enter a valid time", "the number of copies must be between 0 and 366", "keep at least one copy", "there are no files to back up", "enter whole numbers", "wrong name or password", "too many attempts, try again in 15 minutes", "the password must have at least 10 characters", "the current password is wrong", "this name is already taken",
  "at least one active administrator must remain", "use 2 to 64 letters, digits, dots or dashes for the name", "your account does not allow this", "only an administrator can change the server configuration",
  "the SOA record cannot be deleted", "enter exactly one statement", "the statement is empty", "invalid e-mail address", "no SSH host key found", "invalid host name", "this is not a backup archive", "record value is empty",
  "set the password of backups first, nothing leaves this server unlocked", "the password of backups needs 10 to 200 characters on one line", "keep 1 to 1000 backups for at most 3650 days", "there can be at most 20 targets", "this target does not exist any more", "add a target and turn it on first", "another backup task is running, wait until it finishes",
  "the password does not open this backup, or the file is damaged", "there is not enough free space on this server", "there is not enough free space", "a program is missing on this server: openssl", "a program is missing on this server: smbclient (dnf install samba-client)", "the backup contains something that does not belong there, it was not used", "the backup is too large", "the backup is damaged", "this is not a backup of Aerie", "the backup is damaged, a file does not match its checksum", "the database in the backup is not complete", "there is no backup of this server yet", "no active administrator is in the backup", "the key in the backup does not open the stored passwords", "the file is not here any more, choose it again", "the file did not arrive complete, try again", "choose what to put back", "the configuration of Aerie in the backup cannot be read", "the configuration of BIND is not in the backup", "the backup was interrupted three times", "a backup is running, install the update when it finishes", "the file came back different than it was sent", "the backup was made by a newer version, update this application first",
  "a field is too long or has more than one line", "a field must not start with a dash", "the folder must not contain ..", "enter the full path of the folder", "enter the name or address of the server", "the port is 1 to 65535", "the account must not contain spaces or : @ / \\", "the folder contains a character that cannot be used here", "enter the name of the share", "the domain contains a character that cannot be used here", "the server has changed, enter the password again", "the SSH certificate is the single line of a file ending with -cert.pub", "insert the certificate of the authority in PEM format", "the fingerprint has 64 hexadecimal digits, Try shows the one of the server", "the server did not show its host key, check the address, port and firewall", "this is not a private key", "the key cannot be read, it may need its passphrase", "the key does not belong to this certificate", "the certificate with its key cannot be read, check the file and its password",
  "nothing is mounted there, mount the network share first", "the server shows a different certificate than the pinned one", "the host key of the server is not trusted yet", "enter a password or create a key", "the server shows a different host key than the trusted one", "there is no such share on the server", "the file on the server has a different size than the sent one", "the server does not list the file after it was sent", "the server did not answer in time", "the server refuses connections on this port", "the server is not reachable from here, check the network and firewall", "the server closed the connection", "the server shows a different host key than a moment ago, compare it again", "backups cannot be stored in this folder, choose another one, for example /var/backups/aerie", "the folder must not lead through a symbolic link", "the folder above does not belong to root, create this one by hand",
  "enter a network such as 192.0.2.0/24", "the network is too large", "this size does not fit into the network", "a text is too long", "the VLAN number is 1 to 4094", "wrong list of fields", "choose one of the offered looks", "choose one of the offered colours", "the gateway must be an address of this network", "this network is already in the plan", "a network can be divided into 2 to 256 parts", "choose the state of the address", "this VLAN is already in the plan",
  "Webglobe is not connected, an administrator connects it in the settings", "the account asks for a one-time code, use an API token instead of the password", "the account asks for a code from a text message, use an API token instead of the password", "the account asks for a code from an e-mail, use an API token instead of the password", "the address of the API must start with https://", "enter the login name", "enter the token or password",
  "Webglobe has no DNS records for this domain", "Webglobe sent a record that cannot be read", "Webglobe refused the sign-in", "this public domain is not in the application", "this domain is already here", "this domain is not in the account", "these changes cannot be published, open the review again", "the domain is being transferred, its DNS cannot be changed now", "the change does not say what it was made from, discard it and make it again", "one record is changed twice, discard the changes and make them again", "import the domain again first", "this changes a large part of the domain and was not confirmed, or the domain changed meanwhile. Open the review again", "this is the first import, there is nothing to go back to", "the record value has a wrong form", "invalid TTL"];
const PREFIX = ["this zone is not in the backup", "BIND cannot read this zone", "the name of the server is not in DNS", "the server refused the account", "the transfer failed", "the certificate of the server is not trusted", "the account aerie may not write to this folder", "Webglobe refused the sign-in", "Webglobe cannot be reached", "Webglobe answered", "Webglobe sent an answer that cannot be read", "nothing was changed, the domain is as it was before", "only a part was written and it could not be returned, see the history of the domain", "the connection was lost in the middle, it is not known what was written. Read the domain again and check it"];
export const translateError = m => !m ? "" : ERR.includes(m) || ROUTER.includes(m) ? t(m[0].toUpperCase() + m.slice(1)) : PREFIX.some(p => m.startsWith(p + ":")) ? t(m[0].toUpperCase() + m.slice(1, m.indexOf(":"))) + ": " + translateError(m.slice(m.indexOf(":") + 2)) : m.replace(/^the update server is not reachable/, t("The update server is not reachable")).replace(/^the update server answered with code (\d+)$/, (_, n) => t("The update server answered with code {n}. Check the update address.", { n })).replace(/^validation failed, nothing was changed/, t("BIND refused the change, nothing was modified:"));

let last = null;
/** Also notices changes made on the server meanwhile: they are already loaded, only the page has to be drawn again. */
export async function checkDrift() { try { const d = await api("/drift"), news = last !== null && d.change !== last; last = d.change; if (S.me) S.me.backup = d.backup; set({ drift: d.drift, refused: d.refused, problems: d.problems, raise: d.raise, confNewer: d.conf_newer }); if (news) { if (d.by === "server") toast(t("Changes made on the server were loaded")); if (d.by === "Webglobe") toast(t("Changes made at Webglobe were loaded")); await refresh(); } } catch { /* shown elsewhere */ } }
export async function loadDhcp() { try { set({ dhcp: await api("/dhcp") }); } catch { /* the page shows its own state */ } }
export async function refresh() { last = null; const [z, u, cloud] = await Promise.all([api("/zones"), api("/types"), api("/cloud")]); set({ zones: z.zones, used: u, cloud, rev: S.rev + 1 }); checkDrift(); loadDhcp(); }
export const can = r => ({ viewer: 0, editor: 1, admin: 2 })[S.me?.role] >= ({ viewer: 0, editor: 1, admin: 2 })[r];

// ---------------------------------------------------------------- navigation
export const loc = () => { const u = new URL(location.href); return { p: u.pathname.split("/").filter(Boolean), q: Object.fromEntries(u.searchParams) }; };
export const go = (url, replace) => { history[replace ? "replaceState" : "pushState"]({}, "", url); if (!replace) scrollTo(0, 0); set({ menu: false }); };
addEventListener("popstate", notify);
document.addEventListener("click", e => { const a = e.target.closest("a[href^='/']"); if (!a || a.target || a.hasAttribute("download") || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return; e.preventDefault(); go(a.getAttribute("href")); });

// --------------------------------------------------------------------- draft
let key = 1;
/** Public domains at Webglobe have ids such as "c5"; they are drafted and published apart from the zones of BIND. */
export const isPublic = zid => String(zid)[0] === "c";
export const zoneById = zid => isPublic(zid) ? S.cloud.zones.find(z => z.id === zid) : S.zones.find(z => z.id === +zid);
/** TTL chosen in the settings of the zone for new records. */
export const prefill = zid => zoneById(zid)?.prefill || "";
export const withTtl = (zid, o) => o.op === "add" && !o.ttl ? { ...o, ttl: prefill(zid) } : o;
export const loadZone = zid => api(isPublic(zid) ? "/cloud/" + zid.slice(1) : "/zones/" + zid).then(z => { if (z.cloud) z.items.forEach(i => { known[i.id] = { fqdn: i.fqdn, rtype: i.rtype, rdata: i.rdata, ttl: i.ttl }; }); if (z.cloud) tidy(zid); return z; });
const known = {}; // the value a change of a public record is made from; the server refuses the change when it is different meanwhile
const save = () => { for (const k in S.draft) if (!S.draft[k].length) delete S.draft[k]; try { sessionStorage.draft = JSON.stringify(S.draft); } catch { /* private mode */ } S.draft = { ...S.draft }; notify(); };
export const ops = zid => S.draft[zid] || [];
export const draftCount = () => Object.values(S.draft).reduce((n, l) => n + l.length, 0);
export const draftZones = pub => Object.keys(S.draft).filter(k => isPublic(k) === !!pub);
/** Whether a change of a public record says the same as the record does: another spelling of an address is no change in DNS. */
const noop = (zid, o) => {
  if (o.op !== "update" || !o.base) return false;
  const z = zoneById(zid)?.name, b = o.base, full = n => (!n || n === "@" ? z + "." : n.endsWith(".") ? n : `${n}.${z}.`).toLowerCase(), v = x => { if (b.rtype !== "AAAA") return x; try { return new URL(`http://[${x.trim()}]/`).hostname; } catch { return x; } };
  return !!z && o.rtype === b.rtype && full(o.name) === b.fqdn.toLowerCase() && String(o.ttl || "") === String(b.ttl || "") && v(o.rdata) === v(b.rdata);
};
function tidy(zid) { const l = S.draft[zid]; if (!isPublic(zid) || !l) return; const k = l.filter(o => !noop(zid, o)); if (k.length !== l.length) { S.draft[zid] = k; save(); } }
/** Merges an operation into the draft: editing an added record changes the addition, and so on. */
export function stage(zid, op) {
  const l = (S.draft[zid] || []).slice();
  if (isPublic(zid) && op.id && !op.key) op = { ...op, base: l.find(o => o.id === op.id)?.base || known[op.id] };
  if (op.op === "add") l.push({ ...op, key: "n" + Date.now().toString(36) + key++ });
  else {
    const i = l.findIndex(o => op.key ? o.key === op.key : o.id === op.id);
    if (op.key) { if (op.op === "delete") l.splice(i, 1); else l[i] = { ...l[i], ...op, op: "add" }; }
    else if (i < 0) l.push(op);
    else l[i] = op.op === "delete" ? op : { ...l[i], ...op, op: "update" };
  }
  S.draft[zid] = l; save(); tidy(zid);
}
export function unstage(zid, o) { S.draft[zid] = (S.draft[zid] || []).filter(x => o.key ? x.key !== o.key : x.id !== o.id); save(); }
/** Without an id the draft of all local zones. */
export function clearDraft(zid) { for (const k of zid ? [zid] : draftZones()) delete S.draft[k]; save(); }
export const publicOps = zid => ops(zid).map(({ key, ...o }) => o);
export const draftRequest = () => ({ zones: Object.fromEntries(draftZones().map(k => [k, { ops: S.draft[k].map(({ key, ...o }) => o) }])) });
export const zoneOf = fqdn => { fqdn = fqdn.toLowerCase().replace(/\.$/, ""); return S.zones.filter(z => z.type === "master" && !z.builtin && (fqdn === z.name || fqdn.endsWith("." + z.name))).sort((a, b) => b.name.length - a.name.length)[0]; };
export const relName = (fqdn, zone) => { const f = fqdn.replace(/\.$/, ""); return f.toLowerCase() === zone.toLowerCase() ? "@" : f.toLowerCase().endsWith("." + zone.toLowerCase()) ? f.slice(0, -zone.length - 1) : f + "."; };
