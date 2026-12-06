#!/usr/bin/env node
// Site check for hexbanker.com (GitHub Pages, served from main /).
// Dependency-free. Fails (exit 1) when:
//   - a critical file is missing: the App Store links to /privacy/ and /support/,
//     so moving or deleting them breaks App Review links;
//   - CNAME is not exactly the custom domain;
//   - an HTML file does not parse cleanly (doctype, lang, title, balanced tags);
//   - an internal link, asset, #fragment, canonical URL or sitemap entry points
//     at something that does not exist in the repo.
// Usage: node scripts/check-site.mjs [rootDir]

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative, dirname, posix } from 'node:path';

const ROOT = process.argv[2] ?? process.cwd();
const DOMAIN = 'hexbanker.com';
const CRITICAL = ['CNAME', '.nojekyll', 'index.html', 'privacy/index.html', 'support/index.html', '404.html', 'style.css'];

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
// Elements whose end tag HTML lets you omit; closed implicitly when a parent closes.
const OPTIONAL_END = new Set(['p', 'li', 'dt', 'dd', 'option', 'optgroup', 'tr', 'td', 'th', 'thead', 'tbody', 'tfoot', 'rt', 'rp', 'colgroup', 'caption']);
const RAW_TEXT = new Set(['script', 'style']);

const errors = [];
const err = (file, msg) => errors.push(`${file}: ${msg}`);

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === '.git' || name === 'node_modules') continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(relative(ROOT, p).split('\\').join('/'));
  }
  return out;
}

const files = walk(ROOT);
const fileSet = new Set(files);

// 1. Critical files + CNAME
for (const f of CRITICAL) if (!fileSet.has(f)) err(f, 'missing (critical page/file)');
if (fileSet.has('CNAME')) {
  const cname = readFileSync(join(ROOT, 'CNAME'), 'utf8').trim();
  if (cname !== DOMAIN) err('CNAME', `expected "${DOMAIN}", found "${cname}"`);
}

// Resolve a site path ("/privacy/", "/style.css", "../x") to a repo file, or null.
function resolveSitePath(fromFile, path) {
  let p = path.startsWith('/') ? path : posix.join('/', posix.dirname(fromFile), path);
  p = posix.normalize(decodeURIComponent(p)).replace(/^\/+/, '');
  if (p === '' || p.endsWith('/')) return fileSet.has(p + 'index.html') ? p + 'index.html' : null;
  if (fileSet.has(p)) return p;
  if (fileSet.has(p + '/index.html')) return p + '/index.html';
  return null;
}

// 2. Parse each HTML file
const pages = new Map(); // file -> { ids:Set, links:[{attr,value}] }
function parseHtml(file, src) {
  if (!/^\s*<!DOCTYPE html>/i.test(src)) err(file, 'missing <!DOCTYPE html>');
  const ids = new Set();
  const links = [];
  const stack = [];
  let titleCount = 0;
  let htmlLang = false;
  // Comment | start/end tag (group 1 = "/", 2 = name, 3 = attributes, 4 = self-closing "/") | doctype.
  const tagRe = new RegExp(String.raw`<!--[\s\S]*?-->|<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*?)(\/?)>|<!DOCTYPE[^>]*>`, 'gi');
  let m;
  const lineOf = (i) => src.slice(0, i).split('\n').length;
  while ((m = tagRe.exec(src))) {
    if (!m[2]) continue; // comment or doctype
    const closing = m[1] === '/';
    const name = m[2].toLowerCase();
    const attrs = m[3] ?? '';
    const selfClosing = m[4] === '/';
    if (!closing) {
      const attrRe = /([^\s=/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
      let a;
      const seen = new Set();
      while ((a = attrRe.exec(attrs))) {
        const an = a[1].toLowerCase();
        const av = a[2] ?? a[3] ?? a[4] ?? '';
        if (seen.has(an)) err(file, `line ${lineOf(m.index)}: duplicate attribute "${an}" on <${name}>`);
        seen.add(an);
        if (an === 'id') {
          if (ids.has(av)) err(file, `line ${lineOf(m.index)}: duplicate id "${av}"`);
          ids.add(av);
        }
        if (an === 'href' || an === 'src') links.push({ tag: name, attr: an, value: av, line: lineOf(m.index) });
        if (name === 'html' && an === 'lang' && av) htmlLang = true;
      }
      if (name === 'title') titleCount++;
      if (VOID.has(name) || selfClosing) continue;
      if (OPTIONAL_END.has(name) && stack.at(-1) === name) stack.pop(); // <li>..<li>
      stack.push(name);
      if (RAW_TEXT.has(name)) {
        const end = src.toLowerCase().indexOf(`</${name}`, tagRe.lastIndex);
        if (end === -1) { err(file, `line ${lineOf(m.index)}: <${name}> never closed`); break; }
        tagRe.lastIndex = end;
      }
    } else {
      if (VOID.has(name)) { err(file, `line ${lineOf(m.index)}: end tag for void element </${name}>`); continue; }
      while (stack.length && stack.at(-1) !== name && OPTIONAL_END.has(stack.at(-1))) stack.pop();
      if (stack.at(-1) === name) stack.pop();
      else err(file, `line ${lineOf(m.index)}: </${name}> does not match open <${stack.at(-1) ?? '(none)'}>`);
    }
  }
  while (stack.length && OPTIONAL_END.has(stack.at(-1))) stack.pop();
  if (stack.length) err(file, `unclosed element(s): ${stack.map((t) => `<${t}>`).join(' ')}`);
  if (!htmlLang) err(file, '<html> has no lang attribute');
  if (titleCount !== 1) err(file, `expected exactly one <title>, found ${titleCount}`);
  return { ids, links };
}

const htmlFiles = files.filter((f) => f.endsWith('.html'));
for (const f of htmlFiles) pages.set(f, parseHtml(f, readFileSync(join(ROOT, f), 'utf8')));

// 3. Links: internal paths, same-domain absolute URLs, and #fragments
let checkedLinks = 0;
for (const [file, { ids, links }] of pages) {
  for (const { tag, attr, value, line } of links) {
    if (/^(mailto:|tel:|data:)/i.test(value)) continue;
    let path = value;
    const abs = value.match(/^https?:\/\/([^/]+)(\/[^?#]*)?/i);
    if (abs) {
      const host = abs[1].toLowerCase();
      if (host !== DOMAIN && host !== `www.${DOMAIN}`) continue; // external
      path = (abs[2] || '/') + value.slice(abs[0].length);
    }
    checkedLinks++;
    const [pathPart, frag] = path.split('#');
    const target = pathPart.split('?')[0] === '' ? file : resolveSitePath(file, pathPart.split('?')[0]);
    if (!target) { err(file, `line ${line}: <${tag} ${attr}="${value}"> points at a missing file`); continue; }
    if (frag && target.endsWith('.html') && !pages.get(target)?.ids.has(frag)) {
      err(file, `line ${line}: <${tag} ${attr}="${value}"> fragment #${frag} not found in ${target}`);
    }
  }
}

// 4. Sitemap entries must exist
if (fileSet.has('sitemap.xml')) {
  const xml = readFileSync(join(ROOT, 'sitemap.xml'), 'utf8');
  for (const [, loc] of xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/g)) {
    checkedLinks++;
    const u = new URL(loc);
    if (u.hostname !== DOMAIN) err('sitemap.xml', `${loc}: not on ${DOMAIN}`);
    else if (!resolveSitePath('sitemap.xml', u.pathname)) err('sitemap.xml', `${loc}: no such page`);
  }
}

if (errors.length) {
  console.error(`Site check FAILED (${errors.length} problem${errors.length === 1 ? '' : 's'}):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}
console.log(`Site check passed: ${htmlFiles.length} HTML files parsed, ${checkedLinks} internal links/URLs resolved, ${CRITICAL.length} critical files present, CNAME = ${DOMAIN}.`);
