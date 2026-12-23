// Every resource record type BIND 9.18 can load, described as a form.
// field: [key, kind, en, cs, options]
const ALG = [[8, "8 RSA/SHA-256"], [13, "13 ECDSA P-256"], [14, "14 ECDSA P-384"], [15, "15 Ed25519"], [16, "16 Ed448"], [10, "10 RSA/SHA-512"], [7, "7 RSA/SHA-1 NSEC3"], [5, "5 RSA/SHA-1"], [0, "0 (delete)"]];
const DIGEST = [[2, "2 SHA-256"], [4, "4 SHA-384"], [1, "1 SHA-1"], [0, "0 (delete)"]];
const USAGE = [[3, "3 DANE-EE"], [2, "2 DANE-TA"], [1, "1 PKIX-EE"], [0, "0 PKIX-TA"]];
const SELECT = [[1, "1 public key"], [0, "0 whole certificate"]];
const MATCH = [[1, "1 SHA-256"], [2, "2 SHA-512"], [0, "0 exact"]];
const TLSA = [["usage", "enum", "Usage", "Použití", USAGE], ["selector", "enum", "Selector", "Selektor", SELECT], ["match", "enum", "Matching", "Porovnání", MATCH], ["data", "hex", "Certificate data", "Data certifikátu"]];
const DS = [["tag", "u16", "Key tag", "Key tag"], ["alg", "enum", "Algorithm", "Algoritmus", ALG], ["dt", "enum", "Digest type", "Typ otisku", DIGEST], ["digest", "hex", "Digest", "Otisk"]];
const DNSKEY = [["flags", "enum", "Flags", "Příznaky", [[257, "257 KSK/CSK"], [256, "256 ZSK"], [385, "385 KSK revoked"], [0, "0 (delete)"]]], ["proto", "enum", "Protocol", "Protokol", [[3, "3"]]], ["alg", "enum", "Algorithm", "Algoritmus", ALG], ["key", "b64", "Public key", "Veřejný klíč"]];
const SIG = [["covered", "text", "Type covered", "Podepsaný typ"], ["alg", "enum", "Algorithm", "Algoritmus", ALG], ["labels", "u8", "Labels", "Počet částí"], ["ottl", "u32", "Original TTL", "Původní TTL"], ["exp", "time", "Expires", "Platí do"], ["inc", "time", "Signed", "Podepsáno"], ["tag", "u16", "Key tag", "Key tag"], ["signer", "host", "Signer", "Podepsal"], ["sig", "b64", "Signature", "Podpis"]];
const SVCB = [["prio", "u16", "Priority", "Priorita", { d: "1" }], ["target", "host", "Target", "Cíl", { d: "." }], ["params", "svc", "Parameters", "Parametry"]];
const TXT = [["text", "strs", "Text", "Text"]];
const HOST = (en, cs) => [["host", "host", en, cs]];
const RAW = [["raw", "raw", "Value", "Hodnota"]];
const T = {
  A: ["address", "IPv4 address of a host", "IPv4 adresa počítače", [["ip", "ip4", "IPv4 address", "IPv4 adresa"]]],
  AAAA: ["address", "IPv6 address of a host", "IPv6 adresa počítače", [["ip", "ip6", "IPv6 address", "IPv6 adresa"]]],
  CNAME: ["alias", "Another name for a host", "Jiné jméno pro počítač", HOST("Points to", "Ukazuje na")],
  DNAME: ["alias", "Redirects a whole subtree of names", "Přesměruje celý podstrom jmen", HOST("Points to", "Ukazuje na")],
  PTR: ["alias", "Name for an address", "Jméno pro adresu", HOST("Host name", "Jméno počítače")],
  MX: ["mail", "Mail server for the domain", "Poštovní server domény", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["host", "host", "Mail server", "Poštovní server"]]],
  TXT: ["text", "Free text: SPF, DKIM, DMARC, verification", "Volný text: SPF, DKIM, DMARC, ověření", TXT],
  SRV: ["service", "Host and port of a service", "Počítač a port služby", [["prio", "u16", "Priority", "Priorita", { d: "0" }], ["weight", "u16", "Weight", "Váha", { d: "5" }], ["port", "u16", "Port", "Port"], ["host", "host", "Server", "Server"]]],
  HTTPS: ["service", "Connection parameters for a web site", "Parametry připojení k webu", SVCB],
  SVCB: ["service", "Connection parameters for any service", "Parametry připojení ke službě", SVCB],
  URI: ["service", "Address (URI) of a service", "Adresa (URI) služby", [["prio", "u16", "Priority", "Priorita", { d: "10" }], ["weight", "u16", "Weight", "Váha", { d: "1" }], ["uri", "str", "URI", "URI"]]],
  NAPTR: ["service", "Rewrite rules, mostly for telephony", "Přepisovací pravidla, hlavně pro telefonii", [["order", "u16", "Order", "Pořadí", { d: "100" }], ["pref", "u16", "Preference", "Preference", { d: "10" }], ["flags", "str", "Flags", "Příznaky", { d: "S" }], ["service", "str", "Service", "Služba", { d: "SIP+D2U" }], ["regexp", "str", "Regular expression", "Regulární výraz", { empty: true }], ["repl", "host", "Replacement", "Náhrada", { d: "." }]]],
  CAA: ["security", "Which authorities may issue certificates", "Které autority smí vydat certifikát", [["flags", "enum", "Critical", "Kritické", [[0, "0 no"], [128, "128 yes"]]], ["tag", "enum", "Property", "Vlastnost", [["issue", "issue"], ["issuewild", "issuewild"], ["iodef", "iodef"], ["issuemail", "issuemail"], ["issuevmc", "issuevmc"], ["contactemail", "contactemail"], ["contactphone", "contactphone"]]], ["value", "str", "Value", "Hodnota", { empty: true }]]],
  TLSA: ["security", "Certificate fingerprint for a TLS service (DANE)", "Otisk certifikátu služby TLS (DANE)", TLSA],
  SSHFP: ["security", "SSH host key fingerprint", "Otisk SSH klíče serveru", [["alg", "enum", "Key type", "Typ klíče", [[4, "4 Ed25519"], [3, "3 ECDSA"], [1, "1 RSA"], [2, "2 DSA"], [6, "6 Ed448"]]], ["fp", "enum", "Fingerprint type", "Typ otisku", [[2, "2 SHA-256"], [1, "1 SHA-1"]]], ["data", "hex", "Fingerprint", "Otisk"]]],
  SMIMEA: ["security", "S/MIME certificate of an e-mail user", "S/MIME certifikát uživatele e-mailu", TLSA],
  OPENPGPKEY: ["security", "OpenPGP key of an e-mail user", "OpenPGP klíč uživatele e-mailu", [["key", "b64", "Public key", "Veřejný klíč"]]],
  CERT: ["security", "Certificate or its location", "Certifikát nebo jeho umístění", [["type", "enum", "Type", "Typ", [["PKIX", "PKIX (X.509)"], ["SPKI", "SPKI"], ["PGP", "PGP"], ["IPKIX", "IPKIX"], ["ISPKI", "ISPKI"], ["IPGP", "IPGP"], ["ACPKIX", "ACPKIX"], ["URI", "URI"], ["OID", "OID"]]], ["tag", "u16", "Key tag", "Key tag", { d: "0" }], ["alg", "enum", "Algorithm", "Algoritmus", [[0, "0 none"], ...ALG.slice(0, 5)]], ["data", "b64", "Certificate", "Certifikát"]]],
  IPSECKEY: ["security", "Public key for IPsec", "Veřejný klíč pro IPsec", [["prec", "u8", "Precedence", "Priorita", { d: "10" }], ["gwt", "enum", "Gateway type", "Typ brány", [[0, "0 none"], [1, "1 IPv4"], [2, "2 IPv6"], [3, "3 name"]]], ["alg", "enum", "Algorithm", "Algoritmus", [[2, "2 RSA"], [1, "1 DSA"], [3, "3 ECDSA"], [4, "4 EdDSA"]]], ["gw", "text", "Gateway", "Brána", { d: "." }], ["key", "b64", "Public key", "Veřejný klíč"]]],
  HIP: ["security", "Host Identity Protocol key", "Klíč Host Identity Protocolu", [["alg", "enum", "Algorithm", "Algoritmus", [[2, "2 RSA"], [1, "1 DSA"], [5, "5 ECDSA"]]], ["hit", "hexw", "Host identity tag", "Identity tag"], ["key", "b64w", "Public key", "Veřejný klíč"], ["rvs", "raw", "Rendezvous servers", "Rendezvous servery", { opt: true }]]],
  DHCID: ["security", "Identifies the DHCP client that owns a name", "Určuje DHCP klienta, kterému jméno patří", [["data", "b64", "Identifier", "Identifikátor"]]],
  KX: ["security", "Key exchange host", "Server pro výměnu klíčů", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["host", "host", "Host", "Server"]]],
  SOA: ["zone", "Start of the zone: serial and timers", "Začátek zóny: serial a časy", [["mname", "host", "Primary server", "Primární server"], ["rname", "host", "Contact", "Kontakt"], ["serial", "u32", "Serial", "Serial"], ["refresh", "ttl", "Refresh", "Obnova"], ["retry", "ttl", "Retry", "Opakování"], ["expire", "ttl", "Expire", "Vypršení"], ["minimum", "ttl", "Negative cache", "Negativní cache"]]],
  NS: ["zone", "Name server of the zone or a delegated subzone", "Jmenný server zóny nebo delegované podzóny", HOST("Name server", "Jmenný server")],
  CSYNC: ["zone", "Asks the parent to copy records", "Žádá nadřazenou zónu o převzetí záznamů", [["serial", "u32", "Serial", "Serial"], ["flags", "u16", "Flags", "Příznaky", { d: "3" }], ["types", "types", "Types", "Typy", { d: "A NS AAAA" }]]],
  ZONEMD: ["zone", "Checksum of the zone", "Kontrolní součet zóny", [["serial", "u32", "Serial", "Serial"], ["scheme", "enum", "Scheme", "Schéma", [[1, "1 simple"]]], ["hash", "enum", "Hash", "Hash", [[1, "1 SHA-384"], [2, "2 SHA-512"]]], ["digest", "hex", "Digest", "Otisk"]]],
  DS: ["dnssec", "Links a signed subzone to this zone", "Propojuje podepsanou podzónu s touto zónou", DS],
  CDS: ["dnssec", "DS the parent zone should publish", "DS, který má zveřejnit nadřazená zóna", DS],
  DLV: ["dnssec", "Lookaside validation (historic)", "Lookaside validace (historické)", DS],
  TA: ["dnssec", "Trust authority (historic)", "Trust authority (historické)", DS],
  DNSKEY: ["dnssec", "Public key that signs the zone", "Veřejný klíč, který podepisuje zónu", DNSKEY],
  CDNSKEY: ["dnssec", "DNSKEY the parent zone should use", "DNSKEY pro nadřazenou zónu", DNSKEY],
  RRSIG: ["dnssec", "Signature, normally created by BIND", "Podpis, běžně ho vytváří BIND", SIG],
  NSEC: ["dnssec", "Next name, normally created by BIND", "Další jméno, běžně ho vytváří BIND", [["next", "host", "Next name", "Další jméno"], ["types", "types", "Types", "Typy"]]],
  NSEC3: ["dnssec", "Hashed next name, created by BIND", "Hash dalšího jména, vytváří ho BIND", [["hash", "enum", "Hash", "Hash", [[1, "1 SHA-1"]]], ["flags", "u8", "Flags", "Příznaky", { d: "0" }], ["iter", "u16", "Iterations", "Iterace", { d: "0" }], ["salt", "hexw", "Salt", "Sůl", { d: "-" }], ["next", "text", "Next hash", "Další hash"], ["types", "types", "Types", "Typy"]]],
  NSEC3PARAM: ["dnssec", "Settings for NSEC3", "Nastavení NSEC3", [["hash", "enum", "Hash", "Hash", [[1, "1 SHA-1"]]], ["flags", "u8", "Flags", "Příznaky", { d: "0" }], ["iter", "u16", "Iterations", "Iterace", { d: "0" }], ["salt", "hexw", "Salt", "Sůl", { d: "-" }]]],
  KEY: ["dnssec", "Key for SIG(0) updates", "Klíč pro aktualizace SIG(0)", [["flags", "u16", "Flags", "Příznaky", { d: "512" }], ["proto", "u8", "Protocol", "Protokol", { d: "3" }], ["alg", "enum", "Algorithm", "Algoritmus", ALG], ["key", "b64", "Public key", "Veřejný klíč"]]],
  SIG: ["dnssec", "Older form of a signature", "Starší podoba podpisu", SIG],
  LOC: ["info", "Geographic position", "Zeměpisná poloha", [["loc", "loc", "Position", "Poloha"]]],
  HINFO: ["info", "Hardware and operating system", "Hardware a operační systém", [["cpu", "str", "Hardware", "Hardware"], ["os", "str", "System", "Systém"]]],
  RP: ["info", "Responsible person", "Odpovědná osoba", [["mbox", "host", "E-mail as a name", "E-mail jako jméno"], ["txt", "host", "Name with TXT details", "Jméno s TXT podrobnostmi", { d: "." }]]],
  SPF: ["info", "Old SPF type, use TXT instead", "Starý typ SPF, místo něj použijte TXT", TXT],
  NINFO: ["info", "Zone status information", "Informace o stavu zóny", TXT],
  AVC: ["info", "Application visibility information", "Informace o viditelnosti aplikace", TXT],
  EUI48: ["address", "48-bit hardware address", "48bitová hardwarová adresa", [["eui", "text", "MAC address", "MAC adresa", { ph: "00-11-22-33-44-55" }]]],
  EUI64: ["address", "64-bit hardware address", "64bitová hardwarová adresa", [["eui", "text", "EUI-64", "EUI-64", { ph: "00-11-22-33-44-55-66-77" }]]],
  APL: ["address", "List of address ranges", "Seznam rozsahů adres", [["list", "apl", "Ranges", "Rozsahy"]]],
  NID: ["address", "ILNP node identifier", "ILNP identifikátor uzlu", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["id", "text", "Node ID", "ID uzlu", { ph: "0014:4fff:ff20:ee64" }]]],
  L32: ["address", "ILNP 32-bit locator", "ILNP 32bitový lokátor", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["ip", "ip4", "Locator", "Lokátor"]]],
  L64: ["address", "ILNP 64-bit locator", "ILNP 64bitový lokátor", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["id", "text", "Locator", "Lokátor", { ph: "2001:0db8:1140:1000" }]]],
  LP: ["address", "ILNP locator pointer", "ILNP odkaz na lokátor", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["host", "host", "Name", "Jméno"]]],
  AMTRELAY: ["service", "Multicast relay", "Multicastové relay", [["prec", "u8", "Precedence", "Priorita", { d: "10" }], ["d", "enum", "Discovery optional", "Zjišťování volitelné", [[0, "0 no"], [1, "1 yes"]]], ["type", "enum", "Relay type", "Typ relay", [[0, "0 none"], [1, "1 IPv4"], [2, "2 IPv6"], [3, "3 name"]]], ["relay", "text", "Relay", "Relay", { d: "." }]]],
  DOA: ["service", "Digital object", "Digitální objekt", [["ent", "u32", "Enterprise", "Enterprise", { d: "0" }], ["type", "u32", "Type", "Typ", { d: "0" }], ["loc", "u8", "Location", "Umístění", { d: "1" }], ["media", "str", "Media type", "Typ média", { d: "text/plain" }], ["data", "b64", "Data", "Data"]]],
  AFSDB: ["service", "AFS database server", "Databázový server AFS", [["sub", "enum", "Subtype", "Podtyp", [[1, "1 AFS"], [2, "2 DCE"]]], ["host", "host", "Server", "Server"]]],
  RT: ["old", "Route through", "Směrování přes server", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["host", "host", "Host", "Server"]]],
  PX: ["old", "X.400 mail mapping", "Mapování pošty X.400", [["pref", "u16", "Priority", "Priorita", { d: "10" }], ["m822", "host", "RFC 822 name", "Jméno RFC 822"], ["mx400", "host", "X.400 name", "Jméno X.400"]]],
  WKS: ["old", "Well known services", "Známé služby", [["ip", "ip4", "Address", "Adresa"], ["proto", "enum", "Protocol", "Protokol", [["tcp", "tcp"], ["udp", "udp"]]], ["ports", "raw", "Ports", "Porty"]]],
  X25: ["old", "X.25 address", "Adresa X.25", [["addr", "str", "Address", "Adresa"]]],
  ISDN: ["old", "ISDN number", "Číslo ISDN", [["addr", "str", "Number", "Číslo"], ["sub", "str", "Subaddress", "Podadresa", { opt: true }]]],
  GPOS: ["old", "Position, replaced by LOC", "Poloha, nahrazeno typem LOC", [["lon", "str", "Longitude", "Délka"], ["lat", "str", "Latitude", "Šířka"], ["alt", "str", "Altitude", "Výška"]]],
  NSAP: ["old", "OSI address", "Adresa OSI", [["addr", "text", "Address", "Adresa", { ph: "0x47.0005.80…" }]]],
  "NSAP-PTR": ["old", "Name for an OSI address", "Jméno pro adresu OSI", HOST("Name", "Jméno")],
  A6: ["old", "IPv6 address, replaced by AAAA", "IPv6 adresa, nahrazeno typem AAAA", RAW],
  NXT: ["old", "Predecessor of NSEC", "Předchůdce NSEC", RAW],
  ATMA: ["old", "ATM address", "Adresa ATM", RAW],
  EID: ["old", "Endpoint identifier", "Identifikátor koncového bodu", RAW],
  NIMLOC: ["old", "Nimrod locator", "Lokátor Nimrod", RAW],
  MB: ["old", "Mailbox host", "Server poštovní schránky", HOST("Host", "Server")],
  MD: ["old", "Mail destination, replaced by MX; BIND refuses it", "Cíl pošty, nahrazeno typem MX; BIND ho odmítá", HOST("Host", "Server")],
  MF: ["old", "Mail forwarder, replaced by MX; BIND refuses it", "Předávání pošty, nahrazeno typem MX; BIND ho odmítá", HOST("Host", "Server")],
  MG: ["old", "Mail group member", "Člen poštovní skupiny", HOST("Mailbox", "Schránka")],
  MR: ["old", "Renamed mailbox", "Přejmenovaná schránka", HOST("New name", "Nové jméno")],
  MINFO: ["old", "Mailing list contacts", "Kontakty poštovní konference", [["r", "host", "Responsible", "Odpovědný"], ["e", "host", "Errors to", "Chyby na"]]],
  RKEY: ["old", "Encryption key", "Šifrovací klíč", DNSKEY],
  SINK: ["old", "Kitchen sink", "Kitchen sink", RAW],
  TALINK: ["old", "Trust anchor link", "Odkaz na trust anchor", [["prev", "host", "Previous", "Předchozí"], ["next", "host", "Next", "Další"]]],
};
export const FAMILIES = [["address", "Addresses", "Adresy"], ["alias", "Names", "Jména"], ["mail", "Mail", "Pošta"], ["text", "Text", "Text"], ["service", "Services", "Služby"], ["security", "Certificates and keys", "Certifikáty a klíče"], ["zone", "Zone", "Zóna"], ["dnssec", "DNSSEC", "DNSSEC"], ["info", "Information", "Informace"], ["old", "Historic", "Historické"]];
export const RR = {};
for (const [k, [family, en, cs, fields]] of Object.entries(T)) RR[k] = { family, en, cs, fields: fields.map(([key, kind, len, lcs, o]) => ({ key, kind, en: len, cs: lcs, opts: Array.isArray(o) ? o : null, ...(o && !Array.isArray(o) ? o : {}) })) };
export const rrInfo = t => RR[t] || { family: "old", en: "Unknown type, written as \\# length hexdata", cs: "Neznámý typ, zapisuje se jako \\# délka hexdata", fields: [{ key: "raw", kind: "raw", en: "Value", cs: "Hodnota" }], unknown: true };
export const family = t => rrInfo(t).family;

export function tokens(s) {
  const out = []; let i = 0;
  while (i < s.length) {
    if (/\s/.test(s[i])) { i++; continue; }
    let b = i, q = false;
    for (; i < s.length; i++) {
      const c = s[i];
      if (c === "\\") { i++; continue; }
      if (q) { if (c === '"') { q = false; if (s[b] === '"') { i++; break; } } }
      else if (c === '"') { if (i > b && s[i - 1] !== "=") break; q = true; }
      else if (/\s/.test(c)) break;
    }
    out.push(s.slice(b, i));
  }
  return out;
}
export function unquote(t) {
  if (t[0] === '"') t = t.slice(1, t.endsWith('"') && t.length > 1 ? -1 : undefined);
  const bytes = []; const enc = new TextEncoder();
  for (let i = 0; i < t.length; i++) {
    if (t[i] === "\\" && /^\d{3}/.test(t.slice(i + 1))) { bytes.push(+t.slice(i + 1, i + 4) & 255); i += 3; }
    else { if (t[i] === "\\" && i + 1 < t.length) i++; const cp = String.fromCodePoint(t.codePointAt(i)); bytes.push(...enc.encode(cp)); i += cp.length - 1; }
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}
const escBytes = a => a.map(b => b === 34 || b === 92 ? "\\" + String.fromCharCode(b) : b < 32 || b > 126 ? "\\" + String(b).padStart(3, "0") : String.fromCharCode(b)).join("");
export const quote = s => '"' + escBytes([...new TextEncoder().encode(s)]) + '"';
export function quoteLong(s) {
  const b = [...new TextEncoder().encode(s)]; if (!b.length) return '""';
  const o = []; for (let i = 0; i < b.length; i += 255) o.push('"' + escBytes(b.slice(i, i + 255)) + '"');
  return o.join(" ");
}
/** A name with inner dots is meant as a full name, so it gets its trailing dot. */
export const fixHost = v => { v = v.trim(); return v && v !== "@" && v.includes(".") && !v.endsWith(".") ? v + "." : v; };

export function parseRdata(type, rdata) {
  const f = rrInfo(type).fields, v = {}, tk = tokens(rdata || "");
  if (tk[0] === "\\#") return { $raw: rdata };
  f.forEach((d, i) => {
    const last = i === f.length - 1;
    if (d.kind === "strs") v[d.key] = tk.splice(0).map(unquote).join("");
    else if (["raw", "loc", "svc", "types", "apl"].includes(d.kind)) v[d.key] = tk.splice(0).join(" ");
    else if (["hex", "b64"].includes(d.kind) || (last && ["hexw", "b64w"].includes(d.kind))) v[d.key] = tk.splice(0).join("");
    else if (d.kind === "str") v[d.key] = tk.length ? unquote(tk.shift()) : "";
    else v[d.key] = tk.shift() ?? "";
    if (d.kind === "enum" && d.opts) { const m = d.opts.find(o => String(o[0]).toLowerCase() === v[d.key].toLowerCase()); if (m) v[d.key] = String(m[0]); }
  });
  return tk.length ? { $raw: rdata } : v;
}
export const defaults = type => Object.fromEntries(rrInfo(type).fields.map(d => [d.key, d.d ?? (d.kind === "enum" ? String(d.opts[0][0]) : "")]));
export function buildRdata(type, v) {
  if ("$raw" in v) return v.$raw.trim();
  return rrInfo(type).fields.map(d => {
    const x = String(v[d.key] ?? "").trim();
    if (d.kind === "strs") return quoteLong(v[d.key] ?? "");
    if (d.kind === "str") return x || !d.opt ? quote(v[d.key] ?? "") : "";
    if (d.kind === "host") return fixHost(x);
    if (["hex", "b64", "hexw", "b64w"].includes(d.kind)) return x.replace(/[\s:]/g, "");
    if (d.key === "eui") return x.replace(/[:.]/g, "-").toLowerCase();
    return x;
  }).filter(Boolean).join(" ");
}
const ip4 = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split(".").every(x => +x < 256);
export const ip6 = s => { try { new URL(`http://[${s}]/`); return s.includes(":"); } catch { return false; } };
/** Returns {fieldKey: messageKey}. The final word always has named-checkzone. */
export function validate(type, v) {
  const e = {}; if ("$raw" in v) { if (!v.$raw.trim()) e.$raw = "Enter a value"; return e; }
  for (const d of rrInfo(type).fields) {
    const x = String(v[d.key] ?? "").trim(), max = { u8: 255, u16: 65535, u32: 4294967295 }[d.kind];
    if (!x) { if (!d.opt && !d.empty && !["svc", "strs"].includes(d.kind)) e[d.key] = "Enter a value"; continue; }
    if (max && (!/^\d+$/.test(x) || +x > max)) e[d.key] = "Enter a whole number up to {max}|" + max;
    if (d.kind === "ip4" && !ip4(x)) e[d.key] = "This is not an IPv4 address";
    if (d.kind === "ip6" && !ip6(x)) e[d.key] = "This is not an IPv6 address";
    if (d.kind === "hex" && (!/^[0-9a-fA-F\s:]+$/.test(x) || x.replace(/[\s:]/g, "").length % 2)) e[d.key] = "Use hexadecimal digits only";
    if (d.kind === "b64" && !/^[A-Za-z0-9+/\s]+={0,2}$/.test(x)) e[d.key] = "This is not valid Base64";
    if (d.kind === "host" && /[\s;()"]/.test(x)) e[d.key] = "A name cannot contain spaces or quotes";
    if (d.kind === "ttl" && !/^(\d+[smhdw]?)+$/i.test(x)) e[d.key] = "Use a time such as 3600, 1h or 1w";
    if (d.kind === "time" && !/^\d{10}(\d{4})?$/.test(x)) e[d.key] = "Use the form YYYYMMDDHHMMSS";
  }
  return e;
}
/** Reverse name of an address. */
export function reverseName(ip) {
  if (ip4(ip)) return ip.split(".").reverse().join(".") + ".in-addr.arpa.";
  if (!ip6(ip)) return null;
  let s = new URL(`http://[${ip}]/`).hostname.slice(1, -1); let [a, b] = s.split("::"); a = a ? a.split(":") : []; b = b ? b.split(":") : [];
  if (s.includes("::")) a = [...a, ...Array(8 - a.length - b.length).fill("0"), ...b];
  return a.map(x => x.padStart(4, "0")).join("").split("").reverse().join(".") + ".ip6.arpa.";
}
