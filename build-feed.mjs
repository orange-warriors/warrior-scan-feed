// Zet de Wordfence scanner-feed om in 256 emmers NDJSON plus een manifest.
// Draait in GitHub Actions en raakt de database nooit aan.
// Gebruik: node build-feed.mjs <feed.json> <uitvoermap>
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";

const [src, outDir] = process.argv.slice(2);
const MAX_KEY = "9".repeat(36);

// --- versiesleutel, identiek aan paragraaf 10 van docs/checkcatalogus.md ---
function verKey(version) {
  const v = String(version ?? "").trim();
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
  "server-side request forgery", "code injection", "command injection",
  "account takeover", "arbitrary user password", "unauthorized access",
];
const MEDIUM = [
  "cross-site scripting", "cross-site request forgery", "information exposure",
  "information disclosure", "insecure direct object reference", "open redirect",
  "arbitrary shortcode execution", "denial of service", "email injection",
  "full path disclosure",
];

function parseTitle(title) {
  const i = String(title ?? "").lastIndexOf(" - ");
  const tail = i < 0 ? "" : title.slice(i + 3).trim();
  if (!tail) return { vuln_class: "", privilege: "", priv_step: 0, class_weight: 2 };

  const m = tail.match(PRIV_RE);
  const rawPriv = m ? (m[2] ?? m[1]) : "";
  const privilege = rawPriv.toLowerCase().replace(/\+$/, "").trim().replace(/\s+/g, "-");
  const vuln_class = tail.replace(PRIV_RE, "").replace(/\s+/g, " ").trim();

  const lc = vuln_class.toLowerCase();
  let class_weight = 2;
  if (HEAVY.some((h) => lc.includes(h))) class_weight = 0;
  else if (MEDIUM.some((h) => lc.includes(h))) class_weight = 1;
  // Een CSRF vraagt altijd dat het slachtoffer op iets klikt, dus nooit zwaar,
  // ook niet als de staart "to Arbitrary File Upload" bevat.
  if (lc.startsWith("cross-site request forgery")) class_weight = 1;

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
