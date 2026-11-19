// Apply one ordered translation array to the batch of source strings.
// Usage: node scripts/i18n-apply.mjs <batchIndex> <translations.json>
// The array length must match the batch exactly; a mismatch is refused so keys
// and translations can never shift against each other.
import fs from "node:fs";
import path from "node:path";

const [idxRaw, file] = process.argv.slice(2);
const idx = Number(idxRaw);
const batches = JSON.parse(fs.readFileSync("/tmp/i18n-v1-batches.json", "utf8"));
const batch = batches[idx];
const translations = JSON.parse(fs.readFileSync(file, "utf8"));
if (!batch) throw new Error(`no batch ${idx}`);
if (!Array.isArray(translations) || translations.length !== batch.length) {
  throw new Error(`batch ${idx}: ${batch.length} keys but ${translations?.length} translations`);
}
const dictPath = path.resolve("src/lib/i18n-en.json");
const dict = JSON.parse(fs.readFileSync(dictPath, "utf8"));
let added = 0;
batch.forEach((zh, i) => {
  const en = translations[i];
  if (typeof en !== "string") return;
  if (!(zh in dict)) added++;
  dict[zh] = en;
});
const sorted = Object.fromEntries(Object.keys(dict).sort((a, b) => a.localeCompare(b, "zh-CN")).map((k) => [k, dict[k]]));
fs.writeFileSync(dictPath, JSON.stringify(sorted, null, 2) + "\n");
console.log(`batch ${idx}: applied ${translations.length}, ${added} new, ${Object.keys(sorted).length} total`);
