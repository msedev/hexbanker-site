#!/usr/bin/env node
// Plain-language summary of the REPORT-ONLY code-health tools (knip, jscpd).
// Zero dependencies, Node >= 20. Extracted from the hexbanker pilot (ADR 0009).
// Never blocks: always exits 0, even on a missing or broken report (it says so
// in the summary instead). Code health is advice, not a gate.
//
//   node scripts/code-health-summary.mjs --tool knip|jscpd --report <json> [--summary <file>]
//
// Docs: docs/security-scanning.md (section "Code-health reports").
import { readFileSync, appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const KNIP_LABELS = {
  files: 'Unused files',
  dependencies: 'Unused dependencies',
  devDependencies: 'Unused dev dependencies',
  unlisted: 'Used but not listed in package.json',
  unresolved: 'Imports that cannot be resolved',
  binaries: 'Unlisted command-line tools',
  exports: 'Exports nothing imports',
  types: 'Exported types nothing imports',
  enumMembers: 'Unused enum members',
  duplicates: 'Duplicate exports',
};

export function summarizeKnip(report, maxList = 15) {
  if (!report || !Array.isArray(report.issues)) throw new Error('knip report has no "issues" array');
  const counts = {};
  const items = {};
  for (const issue of report.issues) {
    for (const key of Object.keys(KNIP_LABELS)) {
      const list = issue[key];
      if (!Array.isArray(list)) continue;
      for (const entry of list) {
        counts[key] = (counts[key] || 0) + 1;
        // duplicates: each entry is a GROUP (array) of names exported for one value.
        const group = Array.isArray(entry) ? entry : null;
        const it = group ? group[0] || {} : entry;
        const name = group ? group.map((g) => g?.name).join(', ') : it.name;
        const where = key === 'files' ? issue.file : `${issue.file}${it.line ? `:${it.line}` : ''}`;
        (items[key] = items[key] || []).push(key === 'files' ? where : `${name} (${where})`);
      }
    }
  }
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const lines = [`### unused-code (knip): ${total} finding(s), report only`, ''];
  if (!total) lines.push('Nothing unused found.');
  for (const key of Object.keys(KNIP_LABELS)) {
    if (!counts[key]) continue;
    lines.push(`**${KNIP_LABELS[key]}: ${counts[key]}**`);
    items[key].slice(0, maxList).forEach((x) => lines.push(`- ${x}`));
    if (items[key].length > maxList) lines.push(`- ...and ${items[key].length - maxList} more`);
    lines.push('');
  }
  lines.push('This never fails the build. Some findings are false positives (files loaded by convention); tune knip.json, see docs/security-scanning.md.');
  return { total, counts, text: lines.join('\n') + '\n' };
}

export function summarizeJscpd(report, top = 5) {
  const t = report && report.statistics && report.statistics.total;
  if (!t || typeof t.percentage !== 'number' || !Array.isArray(report.duplicates)) {
    throw new Error('jscpd report has no statistics.total / duplicates');
  }
  const perFile = new Map();
  for (const c of report.duplicates) {
    for (const f of [c.firstFile, c.secondFile]) {
      if (f && f.name) perFile.set(f.name, (perFile.get(f.name) || 0) + (c.lines || 0));
    }
  }
  const hot = [...perFile.entries()].sort((a, b) => b[1] - a[1]).slice(0, top);
  const biggest = [...report.duplicates].sort((a, b) => (b.lines || 0) - (a.lines || 0)).slice(0, top);
  const lines = [
    `### duplication (jscpd): ${t.percentage.toFixed(2)}% of lines, report only`,
    '',
    `${t.clones} duplicated block(s) across ${t.sources} files; ${t.duplicatedLines} of ${t.lines} lines (${t.duplicatedTokens} tokens).`,
    '',
  ];
  if (hot.length) {
    lines.push('**Files with the most duplicated lines**');
    hot.forEach(([name, n]) => lines.push(`- \`${name}\`: ${n} lines`));
    lines.push('', '**Largest blocks**');
    biggest.forEach((c) => lines.push(`- ${c.lines} lines: \`${c.firstFile.name}:${c.firstFile.start}\` and \`${c.secondFile.name}:${c.secondFile.start}\``));
    lines.push('');
  }
  lines.push('This never fails the build. Scope and exclusions live in .jscpd.json; see docs/security-scanning.md.');
  return { percentage: t.percentage, clones: t.clones, text: lines.join('\n') + '\n' };
}

export function render(tool, reportPath) {
  try {
    const report = JSON.parse(readFileSync(reportPath, 'utf8'));
    return (tool === 'knip' ? summarizeKnip(report) : summarizeJscpd(report)).text;
  } catch (e) {
    return `### ${tool}: report unavailable\n\n${e.message}. Code health never blocks, but the report could not be produced; check the job log.\n`;
  }
}

export function main(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const o = {};
  for (let i = 0; i < argv.length; i++) o[argv[i].replace(/^--/, '')] = argv[++i];
  if (!['knip', 'jscpd'].includes(o.tool) || !o.report) {
    stderr.write('usage: code-health-summary.mjs --tool knip|jscpd --report <json> [--summary <file>]\n');
    return 0;
  }
  const text = render(o.tool, o.report);
  stdout.write(text);
  try {
    if (o.summary) appendFileSync(o.summary, text);
  } catch { /* report-only: never fail */ }
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) process.exitCode = main(process.argv.slice(2));
