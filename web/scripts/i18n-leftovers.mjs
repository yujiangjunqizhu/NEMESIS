import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
const SRC = path.resolve("src");
const CJK = /[一-鿿]/;
function walk(d){const o=[];for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);e.isDirectory()?o.push(...walk(p)):/\.tsx?$/.test(e.name)&&o.push(p);}return o;}
function inT(n){for(let p=n.parent;p;p=p.parent)if(ts.isCallExpression(p)&&ts.isIdentifier(p.expression)&&p.expression.text==="i18nT")return true;return false;}
const out=[];
for(const f of walk(SRC)){
  const text=fs.readFileSync(f,"utf8");
  const sf=ts.createSourceFile(f,text,ts.ScriptTarget.Latest,true,f.endsWith(".tsx")?ts.ScriptKind.TSX:ts.ScriptKind.TS);
  const hits=[];
  function visit(n){
    if(ts.isJsxText(n)&&CJK.test(n.text)&&n.text.trim()) hits.push(["jsx",n.text.trim()]);
    if((ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n))&&CJK.test(n.text)&&!inT(n)){
      if(!(n.parent&&(ts.isImportDeclaration(n.parent)||ts.isExportDeclaration(n.parent)))) hits.push(["str",n.text]);
    }
    if(ts.isTemplateExpression(n)){
      const raw=n.getText();
      if(CJK.test(raw)&&!inT(n)) hits.push(["tpl",raw.slice(0,80)]);
    }
    ts.forEachChild(n,visit);
  }
  visit(sf);
  if(hits.length) out.push([f,hits]);
}
let total=0;
for(const [f,h] of out){ total+=h.length; console.log(f+"  ("+h.length+")"); for(const [k,v] of h.slice(0,8)) console.log("   "+k+": "+JSON.stringify(v).slice(0,140)); }
console.log("TOTAL",total,"in",out.length,"files");
