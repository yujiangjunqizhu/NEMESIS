// Merge a { "中文": "English" } JSON batch into src/lib/i18n-en.json.
// Keys are sorted so the diff stays reviewable across batches.
import fs from "node:fs";
import path from "node:path";

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error("usage: node scripts/i18n-merge.mjs batch1.json [batch2.json ...]");
  process.exit(1);
}
const target = path.resolve("src/lib/i18n-en.json");
const dict = JSON.parse(fs.readFileSync(target, "utf8"));
let added = 0;
for (const file of files) {
  const batch = JSON.parse(fs.readFileSync(file, "utf8"));
  for (const [zh, en] of Object.entries(batch)) {
    if (typeof en !== "string" || en.trim() === "") continue;
    if (!(zh in dict)) added++;
    dict[zh] = en;
  }
}
const sorted = Object.fromEntries(Object.keys(dict).sort((a, b) => a.localeCompare(b, "zh-CN")).map((k) => [k, dict[k]]));
fs.writeFileSync(target, JSON.stringify(sorted, null, 2) + "\n");
console.log(`merged ${files.length} batch(es); ${added} new; ${Object.keys(sorted).length} total`);
