// One-shot i18n codemod for the web app.
//
// It wraps translatable Chinese text with i18nT("...") and records every source
// string it saw so the English dictionary can be filled in. Translation keys are
// the Chinese source strings themselves (see src/lib/i18n.ts).
//
// What it deliberately does NOT touch:
//   - comments
//   - module-level constants (their i18nT call would freeze the language at
//     import time; those labels must translate at render/read time instead)
//   - strings used in comparisons / switch cases (they are logic, not display)
//   - object property keys, imports, ids, class names
//
// Usage:
//   node scripts/i18n-codemod.mjs            # report only
//   node scripts/i18n-codemod.mjs --write    # apply edits
//   node scripts/i18n-codemod.mjs --keys out.json
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";

const SRC = path.resolve("src");
const CJK = /[一-鿿]/;
const IMPORT_LINE = 'import { t as i18nT } from "@/lib/i18n";';
const SAFE_ATTR_PROPS = new Set(["label", "title", "description", "placeholder", "hint", "tooltip", "emptyText"]);
const SAFE_TOAST_METHODS = new Set(["success", "error", "info", "warning", "message"]);
const COMPARISON_OPS = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
]);

const args = process.argv.slice(2);
const write = args.includes("--write");
const keysIdx = args.indexOf("--keys");
const keysPath = keysIdx >= 0 ? args[keysIdx + 1] : null;

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(p));
    else if (/\.(tsx?|ts)$/.test(entry.name)) out.push(p);
  }
  return out;
}

function scriptKind(file) {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  return ts.ScriptKind.TS;
}

function insideFunction(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (
      ts.isFunctionDeclaration(p) ||
      ts.isFunctionExpression(p) ||
      ts.isArrowFunction(p) ||
      ts.isMethodDeclaration(p) ||
      ts.isConstructorDeclaration(p) ||
      ts.isGetAccessorDeclaration(p) ||
      ts.isSetAccessorDeclaration(p)
    ) {
      return true;
    }
  }
  return false;
}

function logicalContext(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (ts.isBinaryExpression(p) && COMPARISON_OPS.has(p.operatorToken.kind)) return true;
    if (ts.isCaseClause(p)) return true;
    if (ts.isImportDeclaration(p) || ts.isExportDeclaration(p)) return true;
  }
  return false;
}

function alreadyTranslated(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (ts.isCallExpression(p) && ts.isIdentifier(p.expression) && p.expression.text === "i18nT") return true;
  }
  return false;
}

function safeStringContext(node) {
  const parent = node.parent;
  if (ts.isJsxExpression(parent) && parent.expression === node) return "expr";
  if (ts.isJsxAttribute(parent) && parent.initializer === node) return "attr";
  if (ts.isCallExpression(parent)) {
    const callee = parent.expression;
    if (ts.isPropertyAccessExpression(callee)) {
      const object = callee.expression.getText();
      const method = callee.name.text;
      if (object === "toast" && SAFE_TOAST_METHODS.has(method)) return "call";
      if (object === "window" && (method === "confirm" || method === "alert")) return "call";
    }
  }
  if (ts.isPropertyAssignment(parent) && parent.initializer === node && ts.isIdentifier(parent.name)) {
    if (SAFE_ATTR_PROPS.has(parent.name.text)) return "prop";
  }
  return null;
}

function transformFile(file) {
  const text = fs.readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKind(file));
  const edits = [];
  const keys = new Set();

  function visit(node) {
    if (ts.isJsxText(node)) {
      const raw = node.text;
      if (CJK.test(raw)) {
        const trimmed = raw.trim();
        if (trimmed && !trimmed.includes("&")) {
          const normalized = trimmed.replace(/\s+/g, " ");
          const at = raw.indexOf(trimmed);
          const lead = raw.slice(0, at);
          const trail = raw.slice(at + trimmed.length);
          edits.push({ start: node.pos, end: node.end, text: `${lead}{i18nT(${JSON.stringify(normalized)})}${trail}` });
          keys.add(normalized);
        }
      }
    }

    if (
      ts.isStringLiteral(node) &&
      CJK.test(node.text) &&
      insideFunction(node) &&
      !alreadyTranslated(node) &&
      !logicalContext(node)
    ) {
      const mode = safeStringContext(node);
      if (mode) {
        const call = `i18nT(${JSON.stringify(node.text)})`;
        edits.push({ start: node.getStart(sf), end: node.end, text: mode === "attr" ? `{${call}}` : call });
        keys.add(node.text);
      }
    }

    ts.forEachChild(node, visit);
  }
  visit(sf);

  let out = text;
  edits.sort((a, b) => a.start - b.start);
  for (let i = edits.length - 1; i >= 0; i--) {
    const e = edits[i];
    out = out.slice(0, e.start) + e.text + out.slice(e.end);
  }

  if (keys.size > 0 && !/from\s+["']@\/lib\/i18n["']/.test(out)) {
    const sf2 = ts.createSourceFile(file, out, ts.ScriptTarget.Latest, true, scriptKind(file));
    const imports = sf2.statements.filter(ts.isImportDeclaration);
    let pos;
    if (imports.length) {
      pos = imports[imports.length - 1].end;
    } else {
      const first = sf2.statements[0];
      pos = first && ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression) ? first.end : 0;
    }
    out = out.slice(0, pos) + "\n" + IMPORT_LINE + out.slice(pos);
  }

  return { out, keys, changed: out !== text };
}

const allKeys = new Set();
let changedFiles = 0;
for (const file of walk(SRC)) {
  const { out, keys, changed } = transformFile(file);
  for (const k of keys) allKeys.add(k);
  if (changed) {
    changedFiles++;
    if (write) fs.writeFileSync(file, out);
  }
}

if (keysPath) {
  const sorted = [...allKeys].sort((a, b) => a.localeCompare(b, "zh-CN"));
  fs.writeFileSync(keysPath, JSON.stringify(sorted, null, 2) + "\n");
  console.log(`wrote ${sorted.length} keys to ${keysPath}`);
}
console.log(`${changedFiles} file(s) ${write ? "rewritten" : "would change"}; ${allKeys.size} unique source strings`);