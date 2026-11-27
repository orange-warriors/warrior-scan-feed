// Zet de Wordfence scanner-feed om in 256 emmers NDJSON plus een manifest.
// Draait in GitHub Actions en raakt de database nooit aan.
// Gebruik: node build-feed.mjs <feed.json> <uitvoermap>
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";

const [src, outDir] = process.argv.slice(2);
const MAX_KEY = "9".repeat(36);

// --- versiesleutel, identiek aan paragraaf 10 van docs/checkcatalogus.md ---
function verKey(version) {
  let v = String(version ?? "").trim();
  // Één leidende v weghalen. Zonder dit is die letter de eerste letter, blijft het
  // releasedeel leeg en valt v4.9.8 onder elk bereik uit. Op 2026-11-27 gemeten:
  // 10 grenzen in de feed beginnen zo, en een plugin-readme schrijft het ook.
  if (v.length > 1 && (v[0] === "v" || v[0] === "V") && v[1] >= "0" && v[1] <= "9") {
    v = v.slice(1);
  }
  const letter = v.match(/[A-Za-z]/);
  const release = letter ? v.slice(0, letter.index) : v;
  const groups = release.split(/[^0-9]+/).filter(Boolean).slice(0, 6);
  let key = "";
  for (let i = 0; i < 6; i++) key += (groups[i] ?? "0").padStart(5, "0");
  if (!letter) return key + "1" + "00000";
  const pre = v.slice(letter.index).match(/[0-9]+/);
  return key + "0" + (pre ? pre[0] : "0").padStart(5, "0");
}

// --- titel ontleden: "<naam> <= <versie> - <privilege> <klasse>" ---
const PRIV_RE =
  /\b(Unauthenticated|Authenticated\s*\(\s*([^)]+?)\s*\)|Authenticated|Missing Authorization)/i;

// Wordfence schrijft dezelfde klasse met en zonder koppeltekens, dus alles wordt
// genormaliseerd voordat er wordt vergeleken. Op 2026-11-26 gemeten op 5091 rijen:
// zonder deze normalisatie viel 20% op de standaardwaarde, met 17%.
const norm = (s) =>
  String(s ?? "").toLowerCase().replace(/[-–—]/g, " ").replace(/\s+/g, " ").trim();

const PRIV_STEP = new Map([
  ["unauthenticated", 0], ["missing-authorization", 0], ["authenticated", 1],
  ["subscriber", 1], ["customer", 1],
  ["contributor", 2], ["author", 2], ["editor", 2], ["shop-manager", 2],
  ["custom", 2], ["custom-role", 2],
  ["administrator", 3], ["admin", 3],
]);

const HEAVY = [
  "remote code execution", "sql injection", "arbitrary file upload",
  "arbitrary file deletion", "arbitrary file read", "arbitrary file download",
  "arbitrary file write", "arbitrary file creation", "php object injection",
  "object injection", "authentication bypass", "privilege escalation",
  "local file inclusion", "remote file inclusion", "directory traversal",
  "path traversal", "server side request forgery", "code injection",
  "command injection", "account takeover", "arbitrary user password",
  "unauthorized access", "arbitrary options update", "action hook injection",
  "arbitrary function execution", "password hash extraction",
].map(norm);
const MEDIUM = [
  "cross site scripting", "cross site request forgery", "information exposure",
  "information disclosure", "insecure direct object reference", "open redirect",
  "arbitrary shortcode execution", "denial of service", "email injection",
  "full path disclosure", "arbitrary javascript execution", "csv injection",
  "html injection", "authorization bypass", "protection mechanism bypass",
  "payment bypass", "content injection", "settings update",
  "arbitrary content deletion", "arbitrary post deletion",
  "sensitive file disclosure",
].map(norm);

function parseTitle(title) {
  const t = String(title ?? "");
  const iLast = t.lastIndexOf(" - ");
  const iFirst = t.indexOf(" - ");
  const tail = iLast < 0 ? "" : t.slice(iLast + 3).trim();
  if (!tail) return { vuln_class: "", privilege: "", priv_step: 0, class_weight: 2 };

  const m = tail.match(PRIV_RE);
  const rawPriv = m ? (m[2] ?? m[1]) : "";
  const privilege = rawPriv.toLowerCase().replace(/\+$/, "").trim().replace(/\s+/g, "-");
  let vuln_class = tail.replace(PRIV_RE, "").replace(/\s+/g, " ").trim();
  // Een titel die eindigt op alleen "Missing Authorization" houdt anders een lege
  // klasse over; dat was 8% van de rijen.
  if (!vuln_class && privilege === "missing-authorization") vuln_class = "Missing Authorization";

  // Zoek de klassewoorden in alles na het EERSTE streepje, niet alleen in de staart.
  // Bij "... - Unauthenticated Privilege Escalation - to Arbitrary Options Update"
  // zou anders alleen dat laatste stuk meetellen en verdwijnt de escalatie uit beeld.
  const scope = iFirst < 0 ? "" : t.slice(iFirst + 3);
  const hay = norm(scope.replace(PRIV_RE, ""));

  let class_weight = 2;
  if (HEAVY.some((h) => hay.includes(h))) class_weight = 0;
  else if (MEDIUM.some((h) => hay.includes(h))) class_weight = 1;
  // Een CSRF vraagt altijd dat het slachtoffer op iets klikt, dus nooit zwaar,
  // ook niet als de staart "to Arbitrary File Upload" bevat.
  if (hay.startsWith("cross site request forgery")) class_weight = 1;

  return { vuln_class, privilege, priv_step: PRIV_STEP.get(privilege) ?? 0, class_weight };
}

// --- omzetten ---
const raw = JSON.parse(readFileSync(src, "utf8"));
const records = Array.isArray(raw) ? raw : Object.values(raw);
const buckets = new Map();
let rows = 0, skippedInfo = 0;

for (const rec of records) {
  if (rec.informational === true) { skippedInfo++; continue; }
  const uuid = rec.id;
  const parsed = parseTitle(rec.title);
  const url = (rec.references ?? []).find((u) => u.includes("/vulnerabilities/id/")) ?? null;
  const published = (rec.published ?? "").slice(0, 10) || null;

  for (const s of rec.software ?? []) {
    const patched = (s.patched_versions ?? [])[0] ?? null;
    for (const r of Object.values(s.affected_versions ?? {})) {
      const from = r.from_version === "*" ? null : r.from_version;
      const to = r.to_version === "*" ? null : r.to_version;
      const bucket = uuid.slice(0, 2).toLowerCase();
      if (!buckets.has(bucket)) buckets.set(bucket, []);
      buckets.get(bucket).push({
        vuln_uuid: uuid,
        software_type: s.type,
        slug: (s.slug ?? "").toLowerCase(),
        software_name: s.name ?? null,
        from_version: from,
        from_key: from ? verKey(from) : "",
        from_inclusive: r.from_inclusive !== false,
        to_version: to,
        to_key: to ? verKey(to) : MAX_KEY,
        to_inclusive: r.to_inclusive !== false,
        patched_version: patched,
        vuln_title: rec.title,
        vuln_class: parsed.vuln_class,
        privilege: parsed.privilege,
        priv_step: parsed.priv_step,
        class_weight: parsed.class_weight,
        record_url: url,
        published,
        bucket,
      });
      rows++;
    }
  }
}

if (rows < 10000) {
  console.error(`Slechts ${rows} rijen. Dat klopt niet, er wordt niets gepubliceerd.`);
  process.exit(1);
}

// --- wegschrijven: altijd alle 256 emmers, ook de lege ---
mkdirSync(outDir, { recursive: true });
const manifest = [];
for (let i = 0; i < 256; i++) {
  const bucket = i.toString(16).padStart(2, "0");
  const list = buckets.get(bucket) ?? [];
  const body = list.map((r) => JSON.stringify(r)).join("\n") + (list.length ? "\n" : "");
  const file = `b-${bucket}.ndjson`;
  writeFileSync(`${outDir}/${file}`, body);
  manifest.push({
    bucket, file, rows: list.length,
    sha256: createHash("sha256").update(body).digest("hex"),
  });
}

writeFileSync(
  `${outDir}/manifest.json`,
  JSON.stringify(
    {
      generated_at: new Date().toISOString(),
      source: "wordfence-intelligence-v3-scanner",
      key_algo: "verkey-36-v1",
      rows,
      buckets: manifest,
    },
    null,
    2,
  ),
);

console.log(
  `${rows} rijen uit ${records.length - skippedInfo} records in 256 emmers, ` +
  `${skippedInfo} informational overgeslagen`,
);
