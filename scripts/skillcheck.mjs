#!/usr/bin/env node
// 技能仓库的自检。思路取自 dslsdzc/rev-skills 的技能工程实践（frontmatter 规范、
// 引用可解析、体积预算、不写死本机路径），这里只保留对本仓库有意义的部分：
//
//   - 每个 skills/<name>/SKILL.md 存在，frontmatter 的 name 必须等于目录名；
//   - description 非空（块标量 `>` 也算）；
//   - 正文里的相对链接（references/…）必须解析得到真实文件；
//   - 单文件行数预算，防止"知识库"退化成一次性灌进上下文的巨文档；
//   - 不出现写死的家目录路径（不同机器上必然失效）。
//
// 只做静态检查：不执行技能里的任何命令。
import { readdirSync, readFileSync, existsSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SKILLS = join(ROOT, "skills");
const SKILL_BUDGET = 450;
// 上游 REA 7.0.0 的 native-and-artifacts / desktop-build 分别为 1328 / 860 行。这些
// references 是按需读取的，不会整篇进上下文，所以按上游原文保留，不为一刀切的行数
// 预算去删知识或拆文件。
const REFERENCE_BUDGET = 1400;

const errors = [];
const warnings = [];

function parseFrontmatter(text) {
  const lines = text.split(/\r?\n/);
  if (lines[0]?.trim() !== "---") return null;
  const end = lines.indexOf("---", 1);
  if (end < 0) return null;
  const fm = {};
  for (let i = 1; i < end; i++) {
    const m = lines[i].match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!m) continue;
    const [, key, rest] = m;
    if (rest === ">" || rest === "|") {
      // 块标量：收集缩进的后续行，直到下一个顶层键
      const parts = [];
      let j = i + 1;
      for (; j < end; j++) {
        if (/^[A-Za-z0-9_-]+:/.test(lines[j])) break;
        parts.push(lines[j].trim());
      }
      fm[key] = parts.join(" ").trim();
      i = j - 1;
    } else {
      fm[key] = rest.replace(/^['"]|['"]$/g, "").trim();
    }
  }
  return fm;
}

function countLines(text) {
  return text.split(/\r?\n/).length;
}

const HOME_PATTERNS = [
  /\/Users\/[A-Za-z0-9._-]+\//g,
  /\/home\/[A-Za-z0-9._-]+\//g,
  /[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\/g,
  /\/private\/tmp\//g,
];

function checkHomePaths(file, text) {
  for (const re of HOME_PATTERNS) {
    const m = text.match(re);
    if (m) errors.push(`${file}: 写死了本机路径 ${m[0]}（换机器必然失效）`);
  }
}

// 链接检查要跳过代码块与行内代码：技能里大量出现"示例输出"（比如
// `[Snapshot](.playwright-cli/page-....yml)`），那是示例文本，不是真链接。
function stripCode(text) {
  return text
    .replace(/^```[\s\S]*?^```/gm, "")
    .replace(/`[^`\n]*`/g, "");
}

function checkLinks(file, text, baseDir) {
  const re = /\]\(([^)\s]+)\)/g;
  let m;
  const scannable = stripCode(text);
  while ((m = re.exec(scannable))) {
    let target = m[1];
    if (/^(https?:|mailto:|#)/.test(target)) continue;
    target = target.split("#")[0].split("?")[0];
    if (!target) continue;
    if (!existsSync(resolve(baseDir, target))) {
      errors.push(`${file}: 链接目标不存在 -> ${target}`);
    }
  }
}

if (!existsSync(SKILLS)) {
  console.error("找不到 skills/ 目录");
  process.exit(1);
}

const dirs = readdirSync(SKILLS, { withFileTypes: true })
  .filter((d) => d.isDirectory() && !d.name.startsWith("."))
  .map((d) => d.name)
  .sort();

let skillCount = 0;
let referenceCount = 0;

for (const name of dirs) {
  const dir = join(SKILLS, name);
  const skillPath = join(dir, "SKILL.md");
  if (!existsSync(skillPath)) {
    errors.push(`skills/${name}: 缺少 SKILL.md`);
    continue;
  }
  skillCount++;
  const text = readFileSync(skillPath, "utf8");
  const fm = parseFrontmatter(text);
  if (!fm) {
    errors.push(`skills/${name}/SKILL.md: 缺少 frontmatter（--- 开头）`);
  } else {
    if (fm.name !== name) {
      errors.push(`skills/${name}/SKILL.md: frontmatter name '${fm.name}' 与目录名不一致`);
    }
    if (!fm.description) {
      errors.push(`skills/${name}/SKILL.md: description 为空`);
    }
  }
  const lines = countLines(text);
  if (lines > SKILL_BUDGET) {
    errors.push(`skills/${name}/SKILL.md: ${lines} 行，超过预算 ${SKILL_BUDGET}`);
  }
  checkHomePaths(`skills/${name}/SKILL.md`, text);
  checkLinks(`skills/${name}/SKILL.md`, text, dir);

  const refDir = join(dir, "references");
  if (existsSync(refDir) && statSync(refDir).isDirectory()) {
    for (const ref of readdirSync(refDir).filter((f) => f.endsWith(".md")).sort()) {
      referenceCount++;
      const refPath = join(refDir, ref);
      const refText = readFileSync(refPath, "utf8");
      const rel = `skills/${name}/references/${ref}`;
      const refLines = countLines(refText);
      if (refLines > REFERENCE_BUDGET) {
        errors.push(`${rel}: ${refLines} 行，超过预算 ${REFERENCE_BUDGET}`);
      }
      checkHomePaths(rel, refText);
      checkLinks(rel, refText, refDir);
    }
  }
}

if (skillCount === 0) errors.push("skills/ 下没有任何技能");

if (errors.length) {
  console.error(`技能自检失败（${errors.length} 项）：`);
  for (const e of errors) console.error("  - " + e);
  process.exit(1);
}
for (const w of warnings) console.warn("  ! " + w);
console.log(`技能自检通过：${skillCount} 个技能，${referenceCount} 篇参考。`);