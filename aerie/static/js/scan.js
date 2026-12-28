// Active scan of own networks: button with progress, and its settings.
import { html, useState, useEffect, useRef, Ico, Btn, Field, Sel, Check, Note, State, useApi, toast, fail } from "./ui.js";
import { t, nf, ago } from "./i18n.js";
import { S, api, can, set, loadDhcp } from "./state.js";
import { segText, utc } from "./network.js";

/** Reads all connected routers now; everything drawn from them follows. */
export function ReadBtn({ label }) {
  const [b, sb] = useState(false), l = (S.dhcp?.routers || []); if (!can("editor") || !l.length) return null;
  const read = async () => { sb(true); try { const x = await api("/dhcp/read", {}); x.errors.length ? fail(x.errors.map(e => t(e)).join("\n")) : toast(t("Data from the router was read")); } catch (e) { fail(e); } await loadDhcp(); sb(false); set({ rev: S.rev + 1 }); };
  return html`<${Btn} icon="refresh-cw" disabled=${b} title=${l.map(r => `${r.identity || r.name}: ${r.last_ok ? t("read {d}", { d: ago(utc(r.last_ok)) }) : t("not read yet")}`).join("\n")} onClick=${read}>${b ? t("Reading") : label || t("Read now")}</${Btn}>`;
}
/** Starts a scan of the given networks (all chosen ones without `nets`) and shows how it goes. */
export function ScanBtn({ nets, kind = "", label }) {
  const [p, sp] = useState(null), was = useRef(false);
  const look = async () => { try { const x = await api("/scan/progress"); sp(x); if (was.current && !x.running) { x.error ? fail(x.error) : toast(t("Scan finished, addresses in use: {n}", { n: nf(x.found) })); set({ rev: S.rev + 1 }); loadDhcp(); } was.current = x.running; } catch { /* the next look tries again */ } };
  useEffect(() => { look(); }, []); useEffect(() => { if (!p?.running) return; const i = setInterval(look, 1500); return () => clearInterval(i); }, [p?.running]);
  if (!can("editor")) return null;
  const go = async () => { try { await api("/scan/run", nets ? { nets } : {}); was.current = true; sp({ running: true, total: 0, done: 0 }); } catch (e) { fail(e); look(); } };
  if (p?.running) return html`<div class="row scanning" role="status"><span class="pulse"></span><span class="small">${p.net ? t("Scanning {n}", { n: p.net }) : t("Scanning")}${p.total > 1 ? ` (${p.done + 1}/${p.total})` : ""}</span><${Btn} cls="s" onClick=${() => api("/scan/stop", {}).catch(fail)}>${t("Stop")}</${Btn}></div>`;
  return html`<${Btn} kind=${kind} icon="radar" onClick=${go}>${label || t("Scan")}</${Btn}>`;
}
const EV = m => m < 60 ? t("every {n} minutes", { n: m }) : m === 60 ? t("every hour") : m === 1440 ? t("once a day") : t("every {n} hours", { n: m / 60 });
export function ScanSettings() {
  const s = useApi(() => api("/scan"), [S.rev]);
  return html`<${State} s=${s}>${() => html`<${Form} d=${s.data} reload=${s.reload} key=${JSON.stringify(s.data.settings)}/>`}</${State}>`;
}
function Form({ d, reload }) {
  const [f, sf] = useState(d.settings), up = o => sf(x => ({ ...x, ...o })), dirty = JSON.stringify(f) !== JSON.stringify(d.settings);
  const save = async () => { try { await api("/scan", { ...f, every: +f.every }); toast(t("Saved")); reload(); } catch (e) { fail(e); } };
  const flip = n => up({ skip: f.skip.includes(n) ? f.skip.filter(x => x !== n) : [...f.skip, n].sort() });
  const list = v6 => d.nets.filter(n => n.net.includes(":") === v6).map(n => html`<label class="check netpick" key=${n.net}><input type="checkbox" checked=${!f.skip.includes(n.net) && (!v6 || f.six)} disabled=${v6 && !f.six} onChange=${() => flip(n.net)}/><span class="mono nn">${n.net}${v6 ? "/64" : ".0/24"}</span><span class="dim grow">${segText(n.segments)}</span><span class="small faint num">${n.at ? `${t("in use: {n}", { n: n.up })}, ${ago(utc(n.at))}` : t("not scanned yet")}</span></label>`);
  return html`<div class="panel"><div class="ph"><h2>${t("Network scan")}</h2><${ScanBtn} label=${t("Scan now")}/></div><div class="pb stack">
      <p class="dim" style="max-width:74ch">${t("The server looks for addresses that are really in use, even when neither DNS nor DHCP knows them. It pings them, tries a few common ports and reads the ARP tables here and in MikroTik. It never changes DNS.")}</p>
      <div class="row wrap"><${Check} v=${f.enabled} set=${v => up({ enabled: v })}>${t("Scan regularly")}</${Check}><${Sel} aria-label=${t("How often")} style="width:auto" v=${f.every} set=${v => up({ every: +v })} opts=${d.every.map(m => [m, EV(m)])}/></div>
      <div class="stack-s"><${Check} v=${f.tcp} set=${v => up({ tcp: v })}>${t("Try common TCP ports on addresses that do not answer ping")}</${Check}><${Check} v=${f.identify} set=${v => up({ identify: v })}>${t("Find out names, web page titles and open services of devices")}</${Check}><${Check} v=${f.six} set=${v => up({ six: v })}>${t("Scan IPv6 too: known addresses and ::1 to ::ff of each network")}</${Check}></div>
      <div class="row wrap"><span>${t("Forget devices that have not answered for")}</span><${Sel} aria-label=${t("Forget devices that have not answered for")} style="width:auto" v=${f.keep} set=${v => up({ keep: +v })} opts=${d.keep.map(n => [n, t("{n} days", { n })])}/></div>
      <p class="small dim" style="max-width:74ch">${t("Until then the address map shows them as offline. IPv6 addresses are forgotten after 60 days at most. Data from MikroTik and DNS stay as they are.")}</p></div></div>
    <div class="panel"><div class="ph"><h2>${t("Networks to scan")}</h2></div><div class="netpicks">${list(false)}${list(true)}</div></div>
    <${Note}><p>${t("Security software and intrusion detection may report the scan. One network takes about 20 seconds.")}</p></${Note}><div><${Btn} kind="primary" disabled=${!dirty} onClick=${save}>${t("Save")}</${Btn}></div>`;
}
